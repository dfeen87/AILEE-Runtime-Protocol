"""Endpoint E2E encrypted, authenticated, durable relay client for AILEE Verify 2.6.

Design invariants:
- Transport keys (Ed25519 signing + X25519 encryption) are stored per case in transport-keys.json
  (mode 0600), strictly separate from AILEE's native service identity and from any Bitcoin wallet.
- Every envelope is encrypted with a fresh ephemeral X25519 key -> HKDF-SHA256 -> AES-256-GCM,
  padded to 4096-byte blocks for small payloads, and signed with the sender's Ed25519 transport key.
- Private files (09-wallet.zip, signed.hex, unsigned-request.json, verified-result.zip, trust.json,
  costs.json) are explicitly forbidden from ever entering the relay outbox or inbox.
- Plain HTTP is refused for non-loopback hosts; remote relays must use HTTPS.
- All outbound and inbound envelopes persist in a WAL-mode SQLite database (relay-state.sqlite3)
  with deterministic msg_id and monotonic seq so crashes, restarts, and dropped connections retry
  cleanly with zero duplicate work or state regression.
- Receiving an envelope NEVER auto-executes, auto-signs, auto-releases evidence, or auto-pays.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from relay import HEX64_RE, http_auth_message

ENV_DOMAIN = "ailee-relay-env/1"
INVITE_PREFIX = "calintio-pair1:"
PAD_BLOCK = 4096
MAX_INNER_BYTES = 1_600_000  # covers 1 MiB evidence + ZIP + headers comfortably
MAX_ENVELOPE_BYTES = 2_621_440
DEFAULT_SESSION_TTL_S = 24 * 3600
MAX_INVITE_LEN = 4096
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

# Strict allowlist of artifacts that may cross the blind relay.
# NEVER include 09-wallet.zip, signed.hex, unsigned-request.json, verified-result.zip, trust.json, costs.json.
RELAY_ALLOWED_KINDS = frozenset(
    {
        "hello",
        "free-check",
        "hello_ack",
        "01-request.zip",
        "02-quote.zip",
        "03-proposal.zip",
        "04-agreement.zip",
        "05-authorized.zip",
        "06-delivery.zip",
        "07-review.zip",
        "08-invoice.zip",
        "10-receipt.zip",
        "notice_declined",
        "notice_stopped",
    }
)

RELAY_FORBIDDEN_KINDS = frozenset(
    {
        "09-wallet.zip",
        "signed.hex",
        "unsigned-request.json",
        "verified-result.zip",
        "trust.json",
        "costs.json",
        "case.json",
        "draft.json",
    }
)

# Maps incoming relay artifact kind -> UI action name.
KIND_TO_ACTION = {
    "buyer": {
        "02-quote.zip": "read_quote",
        "04-agreement.zip": "agreement",
        "06-delivery.zip": "verify",
        "08-invoice.zip": "inspect",
    },
    "operator": {
        "01-request.zip": "inquiry",
        "03-proposal.zip": "proposal",
        "05-authorized.zip": "authorization",
        "07-review.zip": "receive_review",
        "10-receipt.zip": "reconcile",
    },
}


def _sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _encode(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _unique_pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("Duplicate JSON fields")
        d[k] = v
    return d


def _parse(raw: bytes):
    return json.loads(
        raw,
        object_pairs_hook=_unique_pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid JSON constant")),
    )


def _atomic(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp." + secrets.token_hex(6))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def validate_relay_url(url: str) -> str:
    if not isinstance(url, str) or len(url) > 256:
        raise ValueError("Invalid relay URL")
    url = url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path:
        raise ValueError("Relay URL must be a bare origin without path, query or credentials")
    if parsed.scheme == "https":
        if not parsed.hostname:
            raise ValueError("Relay HTTPS host required")
        return url
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return url
    raise ValueError("Non-loopback relay URLs must use HTTPS")


def compute_sas(
    session_id: str,
    op_service_key: str,
    op_transport_key: str,
    op_enc_key: str,
    cu_service_key: str,
    cu_transport_key: str,
    cu_enc_key: str,
) -> str:
    digest = _sha256_bytes(
        _encode(
            [
                "ailee-relay-sas/1",
                session_id,
                op_service_key,
                op_transport_key,
                op_enc_key,
                cu_service_key,
                cu_transport_key,
                cu_enc_key,
            ]
        )
    )
    # 16 Crockford base32 characters = 80 bits of collision resistance for out-of-band check.
    val = int.from_bytes(digest[:10], "big")
    chars = []
    for _ in range(16):
        chars.append(CROCKFORD[val & 31])
        val >>= 5
    code = "".join(reversed(chars))
    return "-".join(code[i : i + 4] for i in range(0, 16, 4))


class TransportKeys:
    def __init__(self, sign_priv: Ed25519PrivateKey, enc_priv: X25519PrivateKey):
        self.sign_priv = sign_priv
        self.enc_priv = enc_priv
        self.sign_pub_hex = sign_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        self.enc_pub_hex = enc_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    @classmethod
    def generate(cls) -> "TransportKeys":
        return cls(Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    @classmethod
    def load_or_create(cls, case_root: Path) -> "TransportKeys":
        path = case_root / "transport-keys.json"
        if path.exists():
            return cls.load(case_root)
        keys = cls.generate()
        doc = {
            "version": "ailee-transport-keys/1",
            "sign_priv": keys.sign_priv.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            ).hex(),
            "sign_pub": keys.sign_pub_hex,
            "enc_priv": keys.enc_priv.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            ).hex(),
            "enc_pub": keys.enc_pub_hex,
        }
        _atomic(path, _encode(doc))
        return keys

    @classmethod
    def load(cls, case_root: Path) -> "TransportKeys":
        path = case_root / "transport-keys.json"
        if not path.is_file() or path.is_symlink():
            raise ValueError("Transport keys unavailable")
        doc = _parse(path.read_bytes())
        if doc.get("version") != "ailee-transport-keys/1":
            raise ValueError("Unsupported transport key format")
        sp = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(doc["sign_priv"]))
        ep = X25519PrivateKey.from_private_bytes(bytes.fromhex(doc["enc_priv"]))
        keys = cls(sp, ep)
        if keys.sign_pub_hex != doc["sign_pub"] or keys.enc_pub_hex != doc["enc_pub"]:
            raise ValueError("Transport key integrity mismatch")
        return keys

    def sign(self, data: bytes) -> str:
        return self.sign_priv.sign(data).hex()

    def auth_headers(self, method: str, path_and_query: str, body: bytes) -> dict[str, str]:
        ts = str(int(time.time()))
        nonce = secrets.token_hex(16)
        sig = self.sign(http_auth_message(method, path_and_query, ts, nonce, body))
        return {
            "X-Relay-Key": self.sign_pub_hex,
            "X-Relay-Timestamp": ts,
            "X-Relay-Nonce": nonce,
            "X-Relay-Signature": sig,
        }


def _pad(raw: bytes) -> bytes:
    framed = struct.pack(">I", len(raw)) + raw
    if len(framed) <= 65536:
        rem = len(framed) % PAD_BLOCK
        pad_len = 0 if rem == 0 else PAD_BLOCK - rem
    else:
        rem = len(framed) % (PAD_BLOCK * 4)
        pad_len = 0 if rem == 0 else (PAD_BLOCK * 4) - rem
    return framed + (b"\x00" * pad_len)


def _unpad(padded: bytes) -> bytes:
    if len(padded) < 4:
        raise ValueError("Truncated padded payload")
    length = struct.unpack(">I", padded[:4])[0]
    if length <= 0 or 4 + length > len(padded):
        raise ValueError("Invalid padded payload length")
    return padded[4 : 4 + length]


def _derive_aead_key(shared: bytes, session_id: str, sender_tk: str, recipient_tk: str, seq: int) -> bytes:
    info = f"{ENV_DOMAIN}|{sender_tk}|{recipient_tk}|{seq}".encode("ascii")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_sha256_bytes(session_id.encode("ascii")),
        info=info,
    ).derive(shared)


def _envelope_aad(
    session_id: str, msg_id: str, seq: int, sender_tk: str, recipient_tk: str, eph_pub_hex: str, expires_at: int
) -> bytes:
    return _encode([ENV_DOMAIN, session_id, msg_id, seq, sender_tk, recipient_tk, eph_pub_hex, expires_at])


def seal_envelope(
    keys: TransportKeys,
    *,
    session_id: str,
    recipient_tk: str,
    recipient_ek: str,
    seq: int,
    kind: str,
    payload: bytes,
    expires_at: int,
    sent_at: int | None = None,
) -> tuple[str, dict]:
    if kind in RELAY_FORBIDDEN_KINDS or kind not in RELAY_ALLOWED_KINDS:
        raise ValueError(f"Artifact kind is not permitted on the relay: {kind}")
    if len(payload) == 0 or len(payload) > MAX_INNER_BYTES:
        raise ValueError("Payload size outside relay limit")
    ts = int(time.time()) if sent_at is None else int(sent_at)
    payload_sha = _sha256_hex(payload)
    msg_id = _sha256_hex(
        _encode(["ailee-relay-msg/1", session_id, keys.sign_pub_hex, seq, payload_sha])
    )
    inner = _encode(
        {
            "v": 1,
            "session_id": session_id,
            "seq": seq,
            "kind": kind,
            "sent_at": ts,
            "expires_at": int(expires_at),
            "payload_sha256": payload_sha,
            "payload_b64": base64.b64encode(payload).decode("ascii"),
        }
    )
    padded = _pad(inner)
    eph_priv = X25519PrivateKey.generate()
    eph_pub_hex = eph_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    peer_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(recipient_ek))
    shared = eph_priv.exchange(peer_pub)
    aes_key = _derive_aead_key(shared, session_id, keys.sign_pub_hex, recipient_tk, seq)
    nonce = os.urandom(12)
    aad = _envelope_aad(session_id, msg_id, seq, keys.sign_pub_hex, recipient_tk, eph_pub_hex, int(expires_at))
    ct = AESGCM(aes_key).encrypt(nonce, padded, aad)
    sig_input = _sha256_bytes(aad) + nonce + _sha256_bytes(ct)
    sig_hex = keys.sign(sig_input)
    env = {
        "v": 1,
        "session_id": session_id,
        "msg_id": msg_id,
        "seq": seq,
        "sender_key": keys.sign_pub_hex,
        "recipient_key": recipient_tk,
        "eph_pub": eph_pub_hex,
        "nonce": nonce.hex(),
        "expires_at": int(expires_at),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "sig": sig_hex,
    }
    if len(_encode(env)) > MAX_ENVELOPE_BYTES:
        raise ValueError("Encrypted envelope exceeds maximum allowed size")
    return msg_id, env


def open_envelope(
    keys: TransportKeys,
    env: dict,
    *,
    session_id: str,
    expected_sender_tk: str | None = None,
    now: int | None = None,
) -> dict:
    required = {
        "v",
        "session_id",
        "msg_id",
        "seq",
        "sender_key",
        "recipient_key",
        "eph_pub",
        "nonce",
        "expires_at",
        "ciphertext",
        "sig",
    }
    if not isinstance(env, dict) or set(env) != required:
        raise ValueError("Malformed encrypted envelope")
    if env["v"] != 1 or env["session_id"] != session_id or env["recipient_key"] != keys.sign_pub_hex:
        raise ValueError("Envelope destination or session mismatch")
    sender_tk = env["sender_key"]
    if not HEX64_RE.fullmatch(str(sender_tk)):
        raise ValueError("Invalid sender transport key")
    if expected_sender_tk is not None and sender_tk != expected_sender_tk:
        raise ValueError("Envelope sender does not match pinned counterpart transport key")
    ts = int(time.time()) if now is None else int(now)
    if type(env["expires_at"]) is not int or env["expires_at"] <= ts:
        raise ValueError("Envelope expired")
    if type(env["seq"]) is not int or env["seq"] < 1:
        raise ValueError("Invalid sequence number")
    nonce = bytes.fromhex(env["nonce"])
    if len(nonce) != 12:
        raise ValueError("Invalid AEAD nonce")
    ct = base64.b64decode(env["ciphertext"].encode("ascii"), validate=True)
    aad = _envelope_aad(
        session_id, env["msg_id"], env["seq"], sender_tk, keys.sign_pub_hex, env["eph_pub"], env["expires_at"]
    )
    sig_input = _sha256_bytes(aad) + nonce + _sha256_bytes(ct)
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(sender_tk)).verify(
            bytes.fromhex(env["sig"]), sig_input
        )
    except (InvalidSignature, ValueError):
        raise ValueError("Invalid envelope signature")
    eph_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(env["eph_pub"]))
    shared = keys.enc_priv.exchange(eph_pub)
    aes_key = _derive_aead_key(shared, session_id, sender_tk, keys.sign_pub_hex, env["seq"])
    try:
        padded = AESGCM(aes_key).decrypt(nonce, ct, aad)
    except InvalidTag:
        raise ValueError("Envelope decryption failed")
    inner = _parse(_unpad(padded))
    expected_inner = {
        "v",
        "session_id",
        "seq",
        "kind",
        "sent_at",
        "expires_at",
        "payload_sha256",
        "payload_b64",
    }
    if not isinstance(inner, dict) or set(inner) != expected_inner:
        raise ValueError("Malformed decrypted message")
    if (
        inner["v"] != 1
        or inner["session_id"] != session_id
        or inner["seq"] != env["seq"]
        or inner["expires_at"] != env["expires_at"]
    ):
        raise ValueError("Inner header mismatch")
    kind = inner["kind"]
    if kind in RELAY_FORBIDDEN_KINDS or kind not in RELAY_ALLOWED_KINDS:
        raise ValueError(f"Refused forbidden artifact kind from relay: {kind}")
    payload = base64.b64decode(inner["payload_b64"].encode("ascii"), validate=True)
    payload_sha = _sha256_hex(payload)
    if not 0 < len(payload) <= MAX_INNER_BYTES or payload_sha != inner["payload_sha256"]:
        raise ValueError("Payload digest mismatch")
    expected_mid = _sha256_hex(
        _encode(["ailee-relay-msg/1", session_id, sender_tk, env["seq"], payload_sha])
    )
    if env["msg_id"] != expected_mid:
        raise ValueError("Envelope msg_id mismatch")
    return {
        "msg_id": env["msg_id"],
        "seq": env["seq"],
        "sender_tk": sender_tk,
        "kind": kind,
        "sent_at": inner["sent_at"],
        "expires_at": inner["expires_at"],
        "payload_sha256": payload_sha,
        "payload": payload,
    }


def make_invite(
    *,
    relay_url: str,
    session_id: str,
    join_token: str,
    op_service_key: str,
    op_transport_key: str,
    op_enc_key: str,
    op_address: str,
    expires_at: int,
) -> str:
    doc = {
        "v": 1,
        "net": "regtest",
        "relay": validate_relay_url(relay_url),
        "sid": session_id,
        "jt": join_token,
        "op_sk": op_service_key,
        "op_tk": op_transport_key,
        "op_ek": op_enc_key,
        "op_addr": op_address,
        "exp": int(expires_at),
    }
    blob = base64.urlsafe_b64encode(_encode(doc)).decode("ascii").rstrip("=")
    return INVITE_PREFIX + blob


def parse_invite(text: str, *, now: int | None = None) -> dict:
    if not isinstance(text, str):
        raise ValueError("Pairing invite must be text")
    text = text.strip()
    if len(text) > MAX_INVITE_LEN or not text.startswith(INVITE_PREFIX):
        raise ValueError("Invalid pairing invite format")
    b64 = text[len(INVITE_PREFIX) :]
    b64 += "=" * (-len(b64) % 4)
    try:
        doc = _parse(base64.urlsafe_b64decode(b64.encode("ascii")))
    except Exception:
        raise ValueError("Corrupted pairing invite")
    required = {"v", "net", "relay", "sid", "jt", "op_sk", "op_tk", "op_ek", "op_addr", "exp"}
    if not isinstance(doc, dict) or set(doc) != required:
        raise ValueError("Unexpected pairing invite fields")
    if doc["v"] != 1 or doc["net"] != "regtest":
        raise ValueError("Invite is not a regtest v1 pairing invite")
    doc["relay"] = validate_relay_url(doc["relay"])
    for k in ("sid", "jt", "op_sk", "op_tk", "op_ek"):
        if not HEX64_RE.fullmatch(str(doc[k])):
            raise ValueError(f"Malformed key or ID in pairing invite: {k}")
    if not re.fullmatch(r"bcrt1q[a-z0-9]{38}", str(doc["op_addr"])):
        raise ValueError("Invalid regtest receiving address in invite")
    ts = int(time.time()) if now is None else int(now)
    if type(doc["exp"]) is not int or doc["exp"] <= ts:
        raise ValueError("Pairing invite expired")
    return doc


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class RelayHTTPClient:
    def __init__(self, relay_url: str, keys: TransportKeys, timeout: float = 10.0):
        self.relay_url = validate_relay_url(relay_url)
        self.keys = keys
        self.timeout = timeout

    def _call(self, method: str, path_and_query: str, payload: dict | None = None) -> tuple[int, dict]:
        body = _encode(payload) if payload is not None else b""
        headers = self.keys.auth_headers(method, path_and_query, body)
        if body:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            self.relay_url + path_and_query, data=body if body else None, headers=headers, method=method
        )
        # Never follow redirects or inherit system HTTP proxies for loopback/private relays.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                return resp.status, _parse(resp.read(MAX_ENVELOPE_BYTES + 65536))
        except urllib.error.HTTPError as err:
            try:
                data = _parse(err.read(65536))
            except Exception:
                data = {"error": f"HTTP {err.code}"}
            return err.code, data

    def create_session(self, session_id: str, join_token: str, ttl_s: int, discoverable: bool = False) -> tuple[int, dict]:
        return self._call(
            "POST",
            "/v1/sessions",
            {
                "session_id": session_id,
                "join_token_sha256": _sha256_hex(join_token.encode("ascii")),
                "operator_enc_key": self.keys.enc_pub_hex,
                "ttl_s": int(ttl_s),
                "discoverable": bool(discoverable),
            },
        )

    def advertise_operator(
        self,
        *,
        session_id: str,
        op_service_key: str,
        op_address: str,
        display_name: str,
        drivers: list[str],
        max_input_bytes: int = 1_048_576,
    ) -> tuple[int, dict]:
        return self._call(
            "POST",
            "/v1/operators/advertise",
            {
                "session_id": session_id,
                "op_service_key": op_service_key,
                "op_enc_key": self.keys.enc_pub_hex,
                "op_address": op_address,
                "display_name": display_name,
                "drivers": list(drivers),
                "max_input_bytes": int(max_input_bytes),
            },
        )

    def list_operators(self, driver: str | None = None) -> tuple[int, dict]:
        q = f"?driver={urllib.parse.quote(driver)}" if driver else ""
        return self._call("GET", "/v1/operators" + q)

    def request_join(self, session_id: str, hello_envelope: dict) -> tuple[int, dict]:
        return self._call(
            "POST",
            f"/v1/sessions/{session_id}/request-join",
            {"customer_enc_key": self.keys.enc_pub_hex, "hello_envelope": hello_envelope},
        )

    def list_pending_joins(self, session_id: str) -> tuple[int, dict]:
        return self._call("GET", f"/v1/sessions/{session_id}/pending-joins")

    def approve_join(self, session_id: str, customer_key: str) -> tuple[int, dict]:
        return self._call("POST", f"/v1/sessions/{session_id}/approve-join", {"customer_key": customer_key})

    def join_session(self, session_id: str, join_token: str) -> tuple[int, dict]:
        return self._call(
            "POST",
            f"/v1/sessions/{session_id}/join",
            {"join_token": join_token, "customer_enc_key": self.keys.enc_pub_hex},
        )

    def post_envelope(self, session_id: str, env: dict) -> tuple[int, dict]:
        return self._call("POST", f"/v1/sessions/{session_id}/messages", env)

    def fetch(self, session_id: str, after: int = 0) -> tuple[int, dict]:
        return self._call("GET", f"/v1/sessions/{session_id}/messages?after={int(after)}&limit=16")

    def ack(self, session_id: str, cursor: int) -> tuple[int, dict]:
        return self._call("POST", f"/v1/sessions/{session_id}/ack", {"cursor": int(cursor)})

    def close(self, session_id: str) -> tuple[int, dict]:
        return self._call("POST", f"/v1/sessions/{session_id}/close", {})


class RelayState:
    """Durable per-case SQLite outbox/inbox/session cursor store."""

    def __init__(self, case_root: Path):
        self.case_root = Path(case_root).resolve()
        self.db_path = self.case_root / "relay-state.sqlite3"
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            existed = self.db_path.exists()
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS session (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        session_id TEXT NOT NULL,
                        relay_url TEXT NOT NULL,
                        role TEXT NOT NULL,
                        join_token TEXT,
                        invite_text TEXT,
                        peer_sk TEXT,
                        peer_tk TEXT,
                        peer_ek TEXT,
                        peer_addr TEXT,
                        sas TEXT,
                        status TEXT NOT NULL,
                        expires_at INTEGER NOT NULL,
                        next_seq INTEGER NOT NULL DEFAULT 1,
                        recv_cursor INTEGER NOT NULL DEFAULT 0,
                        last_sync_at INTEGER,
                        last_error TEXT,
                        peer_online_seen_at INTEGER,
                        created_at INTEGER NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS outbox (
                        msg_id TEXT PRIMARY KEY,
                        seq INTEGER NOT NULL UNIQUE,
                        kind TEXT NOT NULL,
                        payload_sha256 TEXT NOT NULL,
                        envelope_json TEXT NOT NULL,
                        expires_at INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        last_error TEXT,
                        last_attempt_at INTEGER,
                        relay_cursor INTEGER,
                        created_at INTEGER NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS inbox (
                        msg_id TEXT PRIMARY KEY,
                        relay_cursor INTEGER UNIQUE,
                        seq INTEGER,
                        kind TEXT NOT NULL,
                        payload_sha256 TEXT NOT NULL,
                        payload BLOB NOT NULL,
                        sender_tk TEXT NOT NULL,
                        sent_at INTEGER,
                        expires_at INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        reject_reason TEXT,
                        received_at INTEGER NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        at INTEGER NOT NULL,
                        level TEXT NOT NULL,
                        code TEXT NOT NULL,
                        detail TEXT NOT NULL
                    );
                    """
                )
            finally:
                conn.close()
            if not existed:
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass

    def _log(self, conn: sqlite3.Connection, level: str, code: str, detail: str) -> None:
        conn.execute(
            "INSERT INTO events(at, level, code, detail) VALUES(?,?,?,?)",
            (int(time.time()), level, code, detail[:240]),
        )

    def get_session(self) -> dict | None:
        with self._lock:
            conn = self._connect()
            try:
                r = conn.execute("SELECT * FROM session WHERE id=1").fetchone()
                return dict(r) if r else None
            finally:
                conn.close()

    def init_operator_session(
        self,
        *,
        keys: TransportKeys,
        relay_url: str,
        op_service_key: str,
        op_address: str,
        ttl_s: int = DEFAULT_SESSION_TTL_S,
        session_id: str | None = None,
        join_token: str | None = None,
        discoverable: bool = False,
        display_name: str = "Pilot Operator",
        drivers: list[str] | None = None,
    ) -> dict:
        relay_url = validate_relay_url(relay_url)
        existing = self.get_session()
        if existing:
            return existing
        sid = session_id or secrets.token_hex(32)
        jt = join_token or secrets.token_hex(32)
        client = RelayHTTPClient(relay_url, keys)
        status, resp = client.create_session(sid, jt, ttl_s, discoverable=discoverable)
        if status != 200:
            raise ValueError(f"Relay refused session creation ({status}): {resp.get('error', 'unknown')}")
        exp = int(resp["expires_at"])
        if discoverable:
            clean_name = re.sub(r"[^A-Za-z0-9 .,'_()\-]", "", str(display_name)).strip()[:64] or "Pilot Operator"
            dlist = drivers or ["web", "history", "custody", "reuse", "collective"]
            ast, aresp = client.advertise_operator(
                session_id=sid,
                op_service_key=op_service_key,
                op_address=op_address,
                display_name=clean_name,
                drivers=dlist,
                max_input_bytes=1_048_576,
            )
            if ast != 200:
                raise ValueError(f"Relay refused operator listing ({ast}): {aresp.get('error', 'unknown')}")
        invite = make_invite(
            relay_url=relay_url,
            session_id=sid,
            join_token=jt,
            op_service_key=op_service_key,
            op_transport_key=keys.sign_pub_hex,
            op_enc_key=keys.enc_pub_hex,
            op_address=op_address,
            expires_at=exp,
        )
        now = int(time.time())
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR IGNORE INTO session(
                        id, session_id, relay_url, role, join_token, invite_text,
                        status, expires_at, next_seq, recv_cursor, last_sync_at, created_at
                    ) VALUES(1,?,?, 'operator', ?, ?, 'waiting_hello', ?, 1, 0, ?, ?)
                    """,
                    (sid, relay_url, jt, invite, exp, now, now),
                )
                self._log(
                    conn,
                    "info",
                    "session_created",
                    f"Opened bounded relay session until {exp}" + (" (discoverable)" if discoverable else ""),
                )
                conn.execute("COMMIT")
            finally:
                conn.close()
        return self.get_session()

    def init_customer_discovered_session(
        self,
        *,
        keys: TransportKeys,
        relay_url: str,
        operator_entry: dict,
        cu_service_key: str,
    ) -> dict:
        relay_url = validate_relay_url(relay_url)
        sid = operator_entry["session_id"]
        op_sk = operator_entry["op_service_key"]
        op_tk = operator_entry["op_transport_key"]
        op_ek = operator_entry["op_enc_key"]
        op_addr = operator_entry["op_address"]
        exp = int(operator_entry["expires_at"])
        if op_sk == cu_service_key or op_tk == keys.sign_pub_hex:
            raise ValueError("Cannot pair a case with its own identity")
        existing = self.get_session()
        if existing:
            if existing["session_id"] != sid:
                raise ValueError("This case is already bound to a different relay session")
            return existing
        sas = compute_sas(sid, op_sk, op_tk, op_ek, cu_service_key, keys.sign_pub_hex, keys.enc_pub_hex)
        now = int(time.time())
        hello_body = _encode(
            {
                "v": 1,
                "role": "buyer",
                "service_key": cu_service_key,
                "transport_key": keys.sign_pub_hex,
                "enc_key": keys.enc_pub_hex,
                "sas": sas,
            }
        )
        msg_id, hello_env = seal_envelope(
            keys,
            session_id=sid,
            recipient_tk=op_tk,
            recipient_ek=op_ek,
            seq=1,
            kind="hello",
            payload=hello_body,
            expires_at=min(exp, now + 1800),
            sent_at=now,
        )
        client = RelayHTTPClient(relay_url, keys)
        status, resp = client.request_join(sid, hello_env)
        if status != 200:
            raise ValueError(f"Relay refused join request ({status}): {resp.get('error', 'unknown')}")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO session(
                        id, session_id, relay_url, role, join_token, invite_text,
                        peer_sk, peer_tk, peer_ek, peer_addr, sas,
                        status, expires_at, next_seq, recv_cursor, last_sync_at, created_at
                    ) VALUES(1,?,?, 'buyer', NULL, NULL, ?, ?, ?, ?, ?, 'hello_sent', ?, 2, 0, ?, ?)
                    """,
                    (sid, relay_url, op_sk, op_tk, op_ek, op_addr, sas, exp, now, now),
                )
                conn.execute(
                    """
                    INSERT INTO outbox(
                        msg_id, seq, kind, payload_sha256, envelope_json, expires_at,
                        status, attempts, last_attempt_at, created_at
                    ) VALUES(?, 1, 'hello', ?, ?, ?, 'sent', 1, ?, ?)
                    """,
                    (msg_id, _sha256_hex(hello_body), _encode(hello_env).decode("utf-8"), min(exp, now + 1800), now, now),
                )
                self._log(conn, "info", "join_requested", "Sent encrypted pairing request via relay discovery")
                conn.execute("COMMIT")
            finally:
                conn.close()
        return self.get_session()

    def init_customer_session(
        self,
        *,
        keys: TransportKeys,
        invite_text: str,
        cu_service_key: str,
    ) -> dict:
        inv = parse_invite(invite_text)
        if inv["op_sk"] == cu_service_key or inv["op_tk"] == keys.sign_pub_hex:
            raise ValueError("Cannot pair a case with its own identity")
        existing = self.get_session()
        if existing:
            if existing["session_id"] != inv["sid"]:
                raise ValueError("This case is already bound to a different relay session")
            return existing
        client = RelayHTTPClient(inv["relay"], keys)
        status, resp = client.join_session(inv["sid"], inv["jt"])
        if status != 200:
            raise ValueError(f"Relay refused session join ({status}): {resp.get('error', 'unknown')}")
        if resp["operator_key"] != inv["op_tk"] or resp["operator_enc_key"] != inv["op_ek"]:
            raise ValueError("Relay returned mismatched operator keys. Aborting.")
        sas = compute_sas(
            inv["sid"],
            inv["op_sk"],
            inv["op_tk"],
            inv["op_ek"],
            cu_service_key,
            keys.sign_pub_hex,
            keys.enc_pub_hex,
        )
        now = int(time.time())
        exp = min(int(inv["exp"]), int(resp["expires_at"]))
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO session(
                        id, session_id, relay_url, role, join_token, invite_text,
                        peer_sk, peer_tk, peer_ek, peer_addr, sas,
                        status, expires_at, next_seq, recv_cursor, last_sync_at, created_at
                    ) VALUES(1,?,?, 'buyer', ?, NULL, ?, ?, ?, ?, ?, 'hello_sent', ?, 1, 0, ?, ?)
                    """,
                    (
                        inv["sid"],
                        inv["relay"],
                        inv["jt"],
                        inv["op_sk"],
                        inv["op_tk"],
                        inv["op_ek"],
                        inv["op_addr"],
                        sas,
                        exp,
                        now,
                        now,
                    ),
                )
                self._log(conn, "info", "session_joined", "Joined session; sending encrypted hello")
                conn.execute("COMMIT")
            finally:
                conn.close()
        hello_body = _encode(
            {
                "v": 1,
                "role": "buyer",
                "service_key": cu_service_key,
                "transport_key": keys.sign_pub_hex,
                "enc_key": keys.enc_pub_hex,
                "sas": sas,
            }
        )
        self.enqueue(keys, "hello", hello_body, expires_at=exp)
        return self.get_session()

    def confirm_operator_peer(self, keys: TransportKeys, op_service_key: str) -> dict:
        sess = self.get_session()
        if not sess or sess["role"] != "operator" or sess["status"] != "waiting_hello":
            raise ValueError("No operator session awaiting pairing")
        hello = self.get_pending_hello()
        if not hello:
            raise ValueError("No incoming customer pairing request found")
        info = _parse(hello["payload"])
        if info["transport_key"] != hello["sender_tk"]:
            raise ValueError("Customer hello key mismatch")
        if info["service_key"] == op_service_key or info["transport_key"] == keys.sign_pub_hex:
            raise ValueError("Cannot pair with own identity")
        sas = compute_sas(
            sess["session_id"],
            op_service_key,
            keys.sign_pub_hex,
            keys.enc_pub_hex,
            info["service_key"],
            info["transport_key"],
            info["enc_key"],
        )
        if sas != info.get("sas"):
            raise ValueError("SAS verification mismatch")
        # If customer came via discoverable pending_joins, approve atomically on the relay.
        if hello.get("relay_cursor") is None:
            client = RelayHTTPClient(sess["relay_url"], keys)
            try:
                ast, aresp = client.approve_join(sess["session_id"], info["transport_key"])
                if ast != 200:
                    raise ValueError(f"Relay refused join approval ({ast}): {aresp.get('error', 'unknown')}")
            except ValueError:
                raise
            except Exception as exc:
                raise ValueError(f"Could not approve join on relay: {str(exc)[:140]}")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    UPDATE session SET peer_sk=?, peer_tk=?, peer_ek=?, sas=?, status='paired'
                    WHERE id=1
                    """,
                    (info["service_key"], info["transport_key"], info["enc_key"], sas),
                )
                conn.execute("UPDATE inbox SET status='applied' WHERE msg_id=?", (hello["msg_id"],))
                self._log(conn, "info", "peer_paired", f"Paired customer with SAS {sas}")
                conn.execute("COMMIT")
            finally:
                conn.close()
        self.queue_ack(keys, op_service_key)
        return self.get_session()

    def queue_ack(self, keys, op_service_key):
        sess = self.get_session()
        inv = parse_invite(sess["invite_text"])
        if inv["op_sk"] != op_service_key or inv["op_tk"] != keys.sign_pub_hex:
            raise ValueError("Changed operator identity")
        sas = sess["sas"]
        ack_body = _encode(
            {
                "v": 1,
                "role": "operator",
                "service_key": op_service_key,
                "payee": inv["op_addr"],
                "transport_key": keys.sign_pub_hex,
                "enc_key": keys.enc_pub_hex,
                "sas": sas,
            }
        )
        self.enqueue(keys, "hello_ack", ack_body, expires_at=sess["expires_at"])
        return self.get_session()

    def verify_and_apply_hello_ack(self, cu_service_key: str, keys: TransportKeys) -> dict | None:
        sess = self.get_session()
        if not sess or sess["role"] != "buyer" or sess["status"] != "hello_sent":
            return None
        ack = self.get_pending_hello_ack()
        if not ack:
            return None
        info = _parse(ack["payload"])
        expected_sas = compute_sas(
            sess["session_id"],
            sess["peer_sk"],
            sess["peer_tk"],
            sess["peer_ek"],
            cu_service_key,
            keys.sign_pub_hex,
            keys.enc_pub_hex,
        )
        if (
            info.get("role") != "operator"
            or info.get("service_key") != sess["peer_sk"]
            or info.get("payee") != sess["peer_addr"]
            or info.get("transport_key") != sess["peer_tk"]
            or info.get("enc_key") != sess["peer_ek"]
            or info.get("sas") != sess["sas"]
            or expected_sas != sess["sas"]
            or ack["sender_tk"] != sess["peer_tk"]
        ):
            self.mark_inbox(ack["msg_id"], "rejected", "hello_ack keys or SAS mismatch")
            raise ValueError("Operator pairing confirmation mismatch. Refused.")
        self.mark_customer_paired()
        return self.get_session()

    def reject_pending_hello(self, keys: TransportKeys) -> None:
        hello = self.get_pending_hello()
        if hello:
            self.mark_inbox(hello["msg_id"], "rejected", "Operator declined pairing request")
        self.close_session(keys)

    def mark_customer_paired(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("UPDATE session SET status='paired' WHERE id=1")
                conn.execute("UPDATE inbox SET status='applied' WHERE kind='hello_ack' AND status='staged'")
                self._log(conn, "info", "peer_paired", "Operator confirmed pairing")
                conn.execute("COMMIT")
            finally:
                conn.close()

    def enqueue(
        self,
        keys: TransportKeys,
        kind: str,
        payload: bytes,
        *,
        expires_at: int | None = None,
    ) -> dict:
        if kind in RELAY_FORBIDDEN_KINDS or kind not in RELAY_ALLOWED_KINDS:
            raise ValueError(f"Refusing to relay forbidden artifact: {kind}")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                sess = conn.execute("SELECT * FROM session WHERE id=1").fetchone()
                if not sess:
                    conn.execute("ROLLBACK")
                    raise ValueError("Relay session not configured")
                if sess["status"] in ("closed", "expired"):
                    conn.execute("ROLLBACK")
                    raise ValueError("Relay session is closed or expired")
                if kind == "hello":
                    rec_tk, rec_ek = sess["peer_tk"], sess["peer_ek"]
                else:
                    if not (sess["peer_tk"] and sess["peer_ek"]):
                        conn.execute("ROLLBACK")
                        raise ValueError("Counterpart transport keys are not yet pinned")
                    rec_tk, rec_ek = sess["peer_tk"], sess["peer_ek"]
                now = int(time.time())
                exp = min(int(expires_at or sess["expires_at"]), int(sess["expires_at"]))
                if exp <= now:
                    conn.execute("ROLLBACK")
                    raise ValueError("Message or session already expired")
                payload_sha = _sha256_hex(payload)
                # Deduplicate if this exact kind + payload digest is already queued/sent.
                existing = conn.execute(
                    "SELECT * FROM outbox WHERE kind=? AND payload_sha256=?", (kind, payload_sha)
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT")
                    return dict(existing)
                seq = int(sess["next_seq"])
                msg_id, env = seal_envelope(
                    keys,
                    session_id=sess["session_id"],
                    recipient_tk=rec_tk,
                    recipient_ek=rec_ek,
                    seq=seq,
                    kind=kind,
                    payload=payload,
                    expires_at=exp,
                    sent_at=now,
                )
                conn.execute(
                    """
                    INSERT INTO outbox(
                        msg_id, seq, kind, payload_sha256, envelope_json, expires_at,
                        status, attempts, created_at
                    ) VALUES(?,?,?,?,?,?, 'queued', 0, ?)
                    """,
                    (msg_id, seq, kind, payload_sha, _encode(env).decode("utf-8"), exp, now),
                )
                conn.execute("UPDATE session SET next_seq=next_seq+1 WHERE id=1")
                self._log(conn, "info", "outbox_queued", f"Queued {kind} (seq {seq})")
                conn.execute("COMMIT")
                return {
                    "msg_id": msg_id,
                    "seq": seq,
                    "kind": kind,
                    "payload_sha256": payload_sha,
                    "status": "queued",
                }
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def flush_outbox(self, keys: TransportKeys, *, timeout: float = 8.0) -> dict:
        sess = self.get_session()
        if not sess:
            return {"sent": 0, "pending": 0, "error": None}
        client = RelayHTTPClient(sess["relay_url"], keys, timeout=timeout)
        sent = 0
        last_err = None
        now = int(time.time())
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM outbox WHERE status='queued' ORDER BY seq ASC"
                ).fetchall()
            finally:
                conn.close()
        for row in rows:
            if row["expires_at"] <= now:
                with self._lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            "UPDATE outbox SET status='expired', last_error='Expired before delivery' WHERE msg_id=?",
                            (row["msg_id"],),
                        )
                        self._log(conn, "warn", "outbox_expired", f"{row['kind']} expired before delivery")
                    finally:
                        conn.close()
                continue
            env = json.loads(row["envelope_json"])
            try:
                status, resp = client.post_envelope(sess["session_id"], env)
            except Exception as exc:
                last_err = f"Relay unreachable: {str(exc)[:140]}"
                with self._lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            "UPDATE outbox SET attempts=attempts+1, last_error=?, last_attempt_at=? WHERE msg_id=?",
                            (last_err, now, row["msg_id"]),
                        )
                        self._log(conn, "warn", "send_retry", f"Will retry {row['kind']}: {last_err}")
                    finally:
                        conn.close()
                break
            if status == 200:
                sent += 1
                with self._lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            """
                            UPDATE outbox SET status='sent', attempts=attempts+1,
                                last_error=NULL, last_attempt_at=?, relay_cursor=?
                            WHERE msg_id=?
                            """,
                            (now, resp.get("cursor"), row["msg_id"]),
                        )
                        code = "send_duplicate" if resp.get("duplicate") else "send_ok"
                        self._log(conn, "info", code, f"Delivered {row['kind']} (seq {row['seq']})")
                    finally:
                        conn.close()
            elif status in (400, 403, 409, 410, 413):
                last_err = resp.get("error", f"HTTP {status}")
                with self._lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            "UPDATE outbox SET status='failed_permanent', attempts=attempts+1, last_error=?, last_attempt_at=? WHERE msg_id=?",
                            (last_err, now, row["msg_id"]),
                        )
                        if status == 410:
                            conn.execute("UPDATE session SET status='closed' WHERE id=1")
                        self._log(conn, "error", "send_refused", f"Refused {row['kind']}: {last_err}")
                    finally:
                        conn.close()
            else:
                last_err = resp.get("error", f"HTTP {status}")
                with self._lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            "UPDATE outbox SET attempts=attempts+1, last_error=?, last_attempt_at=? WHERE msg_id=?",
                            (last_err, now, row["msg_id"]),
                        )
                        self._log(conn, "warn", "send_retry", f"Temporary error sending {row['kind']}: {last_err}")
                    finally:
                        conn.close()
                break
        with self._lock:
            conn = self._connect()
            try:
                pending = conn.execute("SELECT COUNT(*) FROM outbox WHERE status='queued'").fetchone()[0]
            finally:
                conn.close()
        return {"sent": sent, "pending": pending, "error": last_err}

    def poll_inbox(self, keys: TransportKeys, *, timeout: float = 8.0) -> dict:
        sess = self.get_session()
        if not sess:
            return {"received": 0, "error": None}
        client = RelayHTTPClient(sess["relay_url"], keys, timeout=timeout)
        now = int(time.time())
        try:
            status, resp = client.fetch(sess["session_id"], sess["recv_cursor"])
        except Exception as exc:
            err = f"Relay unreachable: {str(exc)[:140]}"
            with self._lock:
                conn = self._connect()
                try:
                    conn.execute("UPDATE session SET last_error=? WHERE id=1", (err,))
                finally:
                    conn.close()
            return {"received": 0, "error": err}
        if status == 410:
            with self._lock:
                conn = self._connect()
                try:
                    conn.execute("UPDATE session SET status='expired', last_error='Session closed or expired' WHERE id=1")
                    self._log(conn, "warn", "session_gone", "Relay reports session closed or expired")
                finally:
                    conn.close()
            return {"received": 0, "error": "Session closed or expired"}
        if status != 200:
            err = resp.get("error", f"HTTP {status}")
            with self._lock:
                conn = self._connect()
                try:
                    conn.execute("UPDATE session SET last_error=? WHERE id=1", (err,))
                finally:
                    conn.close()
            return {"received": 0, "error": err}
        received = 0
        highest = int(sess["recv_cursor"])
        for item in resp.get("messages", []):
            cur = int(item["cursor"])
            env = item["envelope"]
            highest = max(highest, cur)
            expected_sender = sess["peer_tk"]  # None only for operator waiting_hello
            try:
                opened = open_envelope(
                    keys,
                    env,
                    session_id=sess["session_id"],
                    expected_sender_tk=expected_sender,
                    now=now,
                )
            except ValueError as exc:
                with self._lock:
                    conn = self._connect()
                    try:
                        conn.execute(
                            "INSERT OR IGNORE INTO events(at, level, code, detail) VALUES(?,?,?,?)",
                            (now, "warn", "recv_rejected", f"Cursor {cur}: {str(exc)[:180]}"),
                        )
                    finally:
                        conn.close()
                continue
            with self._lock:
                conn = self._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    dup = conn.execute(
                        "SELECT 1 FROM inbox WHERE msg_id=?", (opened["msg_id"],)
                    ).fetchone()
                    if dup:
                        conn.execute("COMMIT")
                        continue
                    # Enforce single hello for operator before pairing.
                    if opened["kind"] == "hello":
                        if sess["role"] != "operator" or sess["peer_tk"] is not None:
                            self._log(conn, "warn", "recv_ignored", "Unexpected duplicate hello ignored")
                            conn.execute("COMMIT")
                            continue
                    elif sess["peer_tk"] is None:
                        self._log(conn, "warn", "recv_ignored", f"Ignored {opened['kind']} before peer paired")
                        conn.execute("COMMIT")
                        continue
                    elif opened["kind"] == "hello_ack":
                        if sess["role"] != "buyer" or sess["status"] != "hello_sent":
                            self._log(conn, "warn", "recv_ignored", "Unexpected hello_ack ignored")
                            conn.execute("COMMIT")
                            continue
                    else:
                        if opened["kind"] not in KIND_TO_ACTION[sess["role"]] and not opened["kind"].startswith("notice_"):
                            self._log(conn, "warn", "recv_ignored", f"Wrong direction artifact ignored: {opened['kind']}")
                            conn.execute("COMMIT")
                            continue
                    # Detect conflicting seq from same sender.
                    seq_clash = conn.execute(
                        "SELECT msg_id FROM inbox WHERE sender_tk=? AND seq=?",
                        (opened["sender_tk"], opened["seq"]),
                    ).fetchone()
                    if seq_clash:
                        self._log(conn, "error", "recv_equivocation", f"Conflicting seq {opened['seq']} refused")
                        conn.execute("COMMIT")
                        continue
                    conn.execute(
                        """
                        INSERT INTO inbox(
                            msg_id, relay_cursor, seq, kind, payload_sha256, payload,
                            sender_tk, sent_at, expires_at, status, received_at
                        ) VALUES(?,?,?,?,?,?,?,?,?, 'staged', ?)
                        """,
                        (
                            opened["msg_id"],
                            cur,
                            opened["seq"],
                            opened["kind"],
                            opened["payload_sha256"],
                            opened["payload"],
                            opened["sender_tk"],
                            opened["sent_at"],
                            opened["expires_at"],
                            now,
                        ),
                    )
                    self._log(conn, "info", "recv_staged", f"Received {opened['kind']} (seq {opened['seq']})")
                    conn.execute("COMMIT")
                    received += 1
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
                finally:
                    conn.close()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE session SET recv_cursor=?, last_sync_at=?, last_error=NULL, status=CASE WHEN ?='closed' AND status NOT IN ('paired') THEN 'closed' ELSE status END WHERE id=1",
                    (highest, now, resp.get("status")),
                )
            finally:
                conn.close()
        if highest > int(sess["recv_cursor"]):
            try:
                client.ack(sess["session_id"], highest)
            except Exception:
                pass  # harmless; next poll or ack retries
        # Also fetch pending discoverable join requests if operator is waiting_hello.
        if sess["role"] == "operator" and not sess["peer_sk"]:
            try:
                pst, presp = client.list_pending_joins(sess["session_id"])
                if pst == 200:
                    for pj in presp.get("pending_joins", []):
                        env = pj["hello_envelope"]
                        try:
                            opened = open_envelope(
                                keys,
                                env,
                                session_id=sess["session_id"],
                                expected_sender_tk=pj["customer_key"],
                                now=now,
                            )
                        except ValueError:
                            continue
                        if opened["kind"] != "hello":
                            continue
                        with self._lock:
                            conn = self._connect()
                            try:
                                conn.execute("BEGIN IMMEDIATE")
                                dup = conn.execute("SELECT 1 FROM inbox WHERE msg_id=?", (opened["msg_id"],)).fetchone()
                                if not dup:
                                    conn.execute(
                                        """
                                        INSERT INTO inbox(
                                            msg_id, relay_cursor, seq, kind, payload_sha256, payload,
                                            sender_tk, sent_at, expires_at, status, received_at
                                        ) VALUES(?, NULL, ?, 'hello', ?, ?, ?, ?, ?, 'staged', ?)
                                        """,
                                        (
                                            opened["msg_id"],
                                            opened["seq"],
                                            opened["payload_sha256"],
                                            opened["payload"],
                                            opened["sender_tk"],
                                            opened["sent_at"],
                                            opened["expires_at"],
                                            now,
                                        ),
                                    )
                                    self._log(conn, "info", "pending_join_staged", "Received discoverable pairing request")
                                conn.execute("COMMIT")
                            finally:
                                conn.close()
            except Exception:
                pass
        return {"received": received, "error": None, "relay_status": resp.get("status")}

    def sync(self, keys: TransportKeys, *, timeout: float = 8.0) -> dict:
        out = self.flush_outbox(keys, timeout=timeout)
        inc = self.poll_inbox(keys, timeout=timeout)
        return {"out": out, "in": inc, "error": out["error"] or inc["error"]}

    def close_session(self, keys: TransportKeys) -> None:
        sess = self.get_session()
        if not sess:
            return
        try:
            RelayHTTPClient(sess["relay_url"], keys, timeout=5.0).close(sess["session_id"])
        except Exception:
            pass
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE session SET status='closed' WHERE id=1")
                self._log(conn, "info", "session_closed", "Session closed locally")
            finally:
                conn.close()

    def get_pending_hello(self) -> dict | None:
        with self._lock:
            conn = self._connect()
            try:
                r = conn.execute(
                    "SELECT * FROM inbox WHERE kind='hello' AND status='staged' ORDER BY rowid ASC LIMIT 1"
                ).fetchone()
                return dict(r) if r else None
            finally:
                conn.close()

    def get_pending_hello_ack(self) -> dict | None:
        with self._lock:
            conn = self._connect()
            try:
                r = conn.execute(
                    "SELECT * FROM inbox WHERE kind='hello_ack' AND status='staged' ORDER BY seq ASC LIMIT 1"
                ).fetchone()
                return dict(r) if r else None
            finally:
                conn.close()

    def get_staged_for_kind(self, kind: str) -> dict | None:
        now = int(time.time())
        with self._lock:
            conn = self._connect()
            try:
                r = conn.execute(
                    "SELECT * FROM inbox WHERE kind=? AND status='staged' ORDER BY seq DESC LIMIT 1",
                    (kind,),
                ).fetchone()
                if not r:
                    return None
                if r["expires_at"] <= now:
                    conn.execute(
                        "UPDATE inbox SET status='expired', reject_reason='Expired before review' WHERE msg_id=?",
                        (r["msg_id"],),
                    )
                    return None
                return dict(r)
            finally:
                conn.close()

    def get_staged_notice(self) -> dict | None:
        with self._lock:
            conn = self._connect()
            try:
                r = conn.execute(
                    "SELECT * FROM inbox WHERE kind IN ('notice_declined','notice_stopped') AND status='staged' ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                return dict(r) if r else None
            finally:
                conn.close()

    def mark_inbox(self, msg_id: str, status: str, reason: str | None = None) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE inbox SET status=?, reject_reason=? WHERE msg_id=?",
                    (status, reason[:240] if reason else None, msg_id),
                )
                if reason:
                    self._log(conn, "warn", "inbox_" + status, reason)
            finally:
                conn.close()

    def summary(self, keys: TransportKeys | None = None, *, include_invite: bool = True) -> dict:
        sess = self.get_session()
        if not sess:
            return {
                "enabled": False,
                "status": "disconnected",
                "transport_key": keys.sign_pub_hex if keys else None,
            }
        now = int(time.time())
        with self._lock:
            conn = self._connect()
            try:
                out_rows = conn.execute(
                    "SELECT msg_id, seq, kind, payload_sha256, status, attempts, last_error, relay_cursor, created_at FROM outbox ORDER BY seq ASC"
                ).fetchall()
                in_rows = conn.execute(
                    "SELECT msg_id, seq, kind, payload_sha256, sent_at, expires_at, status, reject_reason, received_at FROM inbox ORDER BY seq ASC"
                ).fetchall()
                ev_rows = conn.execute(
                    "SELECT at, level, code, detail FROM events ORDER BY id DESC LIMIT 20"
                ).fetchall()
            finally:
                conn.close()
        pending_hello = None
        if sess["role"] == "operator" and not sess["peer_sk"]:
            h = self.get_pending_hello()
            if h:
                try:
                    info = _parse(h["payload"])
                    pending_hello = {
                        "msg_id": h["msg_id"],
                        "service_key": info["service_key"],
                        "transport_key": info["transport_key"],
                        "sas": info["sas"],
                        "received_at": h["received_at"],
                    }
                except Exception:
                    pass
        staged = []
        for r in in_rows:
            if r["status"] == "staged" and r["kind"] not in ("hello", "hello_ack"):
                staged.append(
                    {
                        "msg_id": r["msg_id"],
                        "kind": r["kind"],
                        "payload_sha256": r["payload_sha256"],
                        "sent_at": r["sent_at"],
                        "expires_at": r["expires_at"],
                        "expired": r["expires_at"] <= now,
                    }
                )
        expired_session = sess["expires_at"] <= now
        return {
            "enabled": True,
            "relay_url": sess["relay_url"],
            "session_id": sess["session_id"],
            "role": sess["role"],
            "status": "expired" if expired_session and sess["status"] != "closed" else sess["status"],
            "expires_at": sess["expires_at"],
            "sas": sess["sas"],
            "peer_sk": sess["peer_sk"],
            "peer_tk": sess["peer_tk"],
            "peer_addr": sess["peer_addr"],
            "transport_key": keys.sign_pub_hex if keys else None,
            "invite": sess["invite_text"] if (include_invite and sess["role"] == "operator" and not sess["peer_sk"]) else None,
            "pending_hello": pending_hello,
            "staged": staged,
            "queued_outbox": sum(1 for r in out_rows if r["status"] == "queued"),
            "failed_outbox": [dict(r) for r in out_rows if r["status"] in ("failed_permanent", "expired")],
            "outbox": [dict(r) for r in out_rows],
            "inbox": [dict(r) for r in in_rows],
            "last_sync_at": sess["last_sync_at"],
            "last_error": sess["last_error"],
            "events": [dict(r) for r in ev_rows],
        }
