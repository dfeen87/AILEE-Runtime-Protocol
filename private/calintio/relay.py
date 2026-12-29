"""Bounded, authenticated, blind, durable relay for AILEE Verify 2.6 private coordination.

Security properties:
- Zero knowledge of payloads: stores only E2E-encrypted, padded envelopes and opaque routing metadata.
- Every mutating/read endpoint (except /health) requires Ed25519 request authentication with
  bounded clock skew (+/-120s) and replay-protected per-key nonces stored in SQLite.
- Session creation is optionally gated by an operator Ed25519 allowlist.
- Customer join requires knowledge of the session's out-of-band join token (only its SHA-256 is stored).
- Once bound, only the two enrolled Ed25519 transport keys may send or read that session's mailbox.
- Strict idempotency on (session_id, sender_key, msg_id) and (session_id, sender_key, seq):
  exact duplicate retries return 200 {"duplicate": true}; conflicting bytes return 409.
- Strict caps on envelope bytes, messages per session, total bytes per session, global sessions,
  global storage, TTL, and per-key request rate.
- WAL-mode SQLite with synchronous=FULL survives process crashes and container restarts.
- No TLS termination inside this module; non-loopback deployment requires an HTTPS reverse proxy
  (e.g., Caddy, nginx, Cloudflare Tunnel) or private WireGuard/Tailscale mesh.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import signal
import sqlite3
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
SIG_DOMAIN = "ailee-relay-http/1"

DEFAULT_MAX_ENVELOPE_BYTES = 2_621_440  # 2.5 MiB serialized envelope JSON
DEFAULT_MAX_SESSION_MESSAGES = 64
DEFAULT_MAX_SESSION_BYTES = 6_291_456  # 6 MiB per session
DEFAULT_MAX_SESSIONS = 100
DEFAULT_MAX_GLOBAL_BYTES = 67_108_864  # 64 MiB total stored ciphertext
DEFAULT_MAX_TTL_S = 7 * 24 * 3600
DEFAULT_DEFAULT_TTL_S = 24 * 3600
DEFAULT_CLOCK_SKEW_S = 120
DEFAULT_NONCE_TTL_S = 300
DEFAULT_RATE_LIMIT_PER_MIN = 180
DEFAULT_MAX_HTTP_BODY = 2_752_512  # slight headroom above envelope cap


class RelayError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise RelayError(400, "Duplicate JSON key")
        out[k] = v
    return out


def _parse_json(raw: bytes) -> dict:
    try:
        obj = json.loads(
            raw,
            object_pairs_hook=_unique_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(RelayError(400, "Invalid JSON constant")),
        )
    except RelayError:
        raise
    except Exception:
        raise RelayError(400, "Invalid JSON body")
    if not isinstance(obj, dict):
        raise RelayError(400, "Expected JSON object")
    return obj


def _encode(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _verify_ed25519(pub_hex: str, sig_hex: str, message: bytes) -> bool:
    if not (HEX64_RE.fullmatch(pub_hex) and HEX128_RE.fullmatch(sig_hex)):
        return False
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pk.verify(bytes.fromhex(sig_hex), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def http_auth_message(method: str, path_and_query: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    return "\n".join(
        [SIG_DOMAIN, method.upper(), path_and_query, timestamp, nonce, _sha256_hex(body)]
    ).encode("ascii")


def _check_b64_size(val, max_decoded: int) -> bytes:
    if not isinstance(val, str) or not val or len(val) > (max_decoded * 4 // 3) + 8:
        raise RelayError(400, "Invalid or oversized base64 field")
    try:
        raw = base64.b64decode(val.encode("ascii"), validate=True)
    except Exception:
        raise RelayError(400, "Malformed base64 field")
    if not raw or len(raw) > max_decoded:
        raise RelayError(413, "Envelope field exceeds size bound")
    return raw


class RelayStore:
    def __init__(
        self,
        db_path: Path,
        *,
        allowed_operators: set[str] | None = None,
        max_envelope_bytes: int = DEFAULT_MAX_ENVELOPE_BYTES,
        max_session_messages: int = DEFAULT_MAX_SESSION_MESSAGES,
        max_session_bytes: int = DEFAULT_MAX_SESSION_BYTES,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        max_global_bytes: int = DEFAULT_MAX_GLOBAL_BYTES,
        max_ttl_s: int = DEFAULT_MAX_TTL_S,
        clock_skew_s: int = DEFAULT_CLOCK_SKEW_S,
        nonce_ttl_s: int = DEFAULT_NONCE_TTL_S,
        rate_limit_per_min: int = DEFAULT_RATE_LIMIT_PER_MIN,
        clock=None,
    ):
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.allowed_operators = set(allowed_operators) if allowed_operators else None
        self.max_envelope_bytes = max_envelope_bytes
        self.max_session_messages = max_session_messages
        self.max_session_bytes = max_session_bytes
        self.max_sessions = max_sessions
        self.max_global_bytes = max_global_bytes
        self.max_ttl_s = max_ttl_s
        self.clock_skew_s = clock_skew_s
        self.nonce_ttl_s = nonce_ttl_s
        self.rate_limit_per_min = rate_limit_per_min
        self._clock = clock or (lambda: int(time.time()))
        self._lock = threading.RLock()
        self._rate: dict[str, deque[float]] = defaultdict(deque)
        self.started_at = self._clock()
        self._init_db()

    def now(self) -> int:
        return int(self._clock())

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            existed = self.db_path.exists()
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS sessions (
                        session_id TEXT PRIMARY KEY,
                        operator_key TEXT NOT NULL,
                        operator_enc_key TEXT NOT NULL,
                        customer_key TEXT,
                        customer_enc_key TEXT,
                        join_token_sha256 TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        closed_at INTEGER,
                        closed_by TEXT,
                        max_messages INTEGER NOT NULL,
                        max_bytes INTEGER NOT NULL,
                        msg_count INTEGER NOT NULL DEFAULT 0,
                        byte_count INTEGER NOT NULL DEFAULT 0,
                        op_acked_cursor INTEGER NOT NULL DEFAULT 0,
                        cu_acked_cursor INTEGER NOT NULL DEFAULT 0,
                        discoverable INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS directory (
                        session_id TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
                        operator_key TEXT NOT NULL,
                        op_service_key TEXT NOT NULL,
                        op_enc_key TEXT NOT NULL,
                        op_address TEXT NOT NULL,
                        display_name TEXT NOT NULL,
                        drivers_json TEXT NOT NULL,
                        max_input_bytes INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS pending_joins (
                        session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                        customer_key TEXT NOT NULL,
                        customer_enc_key TEXT NOT NULL,
                        hello_envelope_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        PRIMARY KEY(session_id, customer_key)
                    );
                    CREATE TABLE IF NOT EXISTS messages (
                        cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                        msg_id TEXT NOT NULL,
                        sender_key TEXT NOT NULL,
                        recipient_key TEXT NOT NULL,
                        seq INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        ciphertext_sha256 TEXT NOT NULL,
                        byte_len INTEGER NOT NULL,
                        envelope_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        UNIQUE(session_id, sender_key, msg_id),
                        UNIQUE(session_id, sender_key, seq)
                    );
                    CREATE INDEX IF NOT EXISTS idx_messages_recv
                        ON messages(session_id, recipient_key, cursor);
                    CREATE TABLE IF NOT EXISTS nonces (
                        caller_key TEXT NOT NULL,
                        nonce TEXT NOT NULL,
                        expires_at INTEGER NOT NULL,
                        PRIMARY KEY(caller_key, nonce)
                    );
                    CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(expires_at);
                    CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at)")
                cols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
                if "discoverable" not in cols:
                    conn.execute("ALTER TABLE sessions ADD COLUMN discoverable INTEGER NOT NULL DEFAULT 0")
            finally:
                conn.close()
            if not existed:
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass

    def _prune(self, conn: sqlite3.Connection, ts: int) -> None:
        conn.execute("DELETE FROM nonces WHERE expires_at <= ?", (ts,))
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (ts,))
        conn.execute("DELETE FROM directory WHERE expires_at <= ?", (ts,))
        conn.execute("DELETE FROM pending_joins WHERE expires_at <= ?", (ts,))

    def _check_rate(self, caller_key: str) -> None:
        mono = time.monotonic()
        with self._lock:
            dq = self._rate[caller_key]
            cutoff = mono - 60.0
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.rate_limit_per_min:
                raise RelayError(429, "Rate limit exceeded")
            dq.append(mono)

    def authenticate(self, method: str, path_and_query: str, headers, body: bytes) -> str:
        key = headers.get("X-Relay-Key", "")
        ts_str = headers.get("X-Relay-Timestamp", "")
        nonce = headers.get("X-Relay-Nonce", "")
        sig = headers.get("X-Relay-Signature", "")
        if not (HEX64_RE.fullmatch(key) and HEX32_RE.fullmatch(nonce) and HEX128_RE.fullmatch(sig)):
            raise RelayError(401, "Missing or malformed relay auth headers")
        if not re.fullmatch(r"[0-9]{9,12}", ts_str):
            raise RelayError(401, "Invalid timestamp")
        ts = int(ts_str)
        now = self.now()
        if abs(now - ts) > self.clock_skew_s:
            raise RelayError(401, "Timestamp outside allowed skew")
        self._check_rate(key)
        msg = http_auth_message(method, path_and_query, ts_str, nonce, body)
        if not _verify_ed25519(key, sig, msg):
            raise RelayError(401, "Invalid request signature")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                row = conn.execute(
                    "SELECT 1 FROM nonces WHERE caller_key=? AND nonce=?", (key, nonce)
                ).fetchone()
                if row is not None:
                    conn.execute("ROLLBACK")
                    raise RelayError(401, "Replayed request nonce")
                conn.execute(
                    "INSERT INTO nonces(caller_key, nonce, expires_at) VALUES(?,?,?)",
                    (key, nonce, now + self.nonce_ttl_s),
                )
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return key

    def health(self) -> dict:
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                self._prune(conn, now)
                active = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
                msgs = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
                stored = conn.execute(
                    "SELECT COALESCE(SUM(byte_count), 0) FROM sessions"
                ).fetchone()[0]
            finally:
                conn.close()
        return {
            "ok": True,
            "protocol": "ailee-blind-relay/1",
            "sessions_active": active,
            "envelopes_stored": msgs,
            "stored_bytes": stored,
            "max_envelope_bytes": self.max_envelope_bytes,
            "uptime_s": max(0, now - self.started_at),
        }

    def create_session(self, caller_key: str, body: dict) -> dict:
        if self.allowed_operators is not None and caller_key not in self.allowed_operators:
            raise RelayError(403, "Operator key not authorized on this relay")
        allowed = {"session_id", "join_token_sha256", "operator_enc_key", "ttl_s", "discoverable"}
        if set(body) - allowed or not {"session_id", "join_token_sha256", "operator_enc_key"}.issubset(body):
            raise RelayError(400, "Invalid session creation fields")
        sid = body["session_id"]
        jt_hash = body["join_token_sha256"]
        op_ek = body["operator_enc_key"]
        ttl_s = body.get("ttl_s", DEFAULT_DEFAULT_TTL_S)
        discoverable = bool(body.get("discoverable", False))
        if not (HEX64_RE.fullmatch(str(sid)) and HEX64_RE.fullmatch(str(jt_hash)) and HEX64_RE.fullmatch(str(op_ek))):
            raise RelayError(400, "Malformed session identifiers")
        if type(ttl_s) is not int or not (60 <= ttl_s <= self.max_ttl_s):
            raise RelayError(400, "Session TTL out of bounds")
        now = self.now()
        exp = now + ttl_s
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                existing = conn.execute("SELECT * FROM sessions WHERE session_id=?", (sid,)).fetchone()
                if existing is not None:
                    if (
                        existing["operator_key"] == caller_key
                        and existing["join_token_sha256"] == jt_hash
                        and existing["operator_enc_key"] == op_ek
                    ):
                        conn.execute("COMMIT")
                        return {
                            "session_id": sid,
                            "expires_at": existing["expires_at"],
                            "duplicate": True,
                            "status": "closed" if existing["closed_at"] else "open",
                        }
                    conn.execute("ROLLBACK")
                    raise RelayError(409, "Session ID already exists with different parameters")
                count = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
                if count >= self.max_sessions:
                    conn.execute("ROLLBACK")
                    raise RelayError(507, "Relay session capacity reached")
                conn.execute(
                    """
                    INSERT INTO sessions(
                        session_id, operator_key, operator_enc_key, join_token_sha256,
                        created_at, expires_at, max_messages, max_bytes, discoverable
                    ) VALUES(?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        sid,
                        caller_key,
                        op_ek,
                        jt_hash,
                        now,
                        exp,
                        self.max_session_messages,
                        self.max_session_bytes,
                        1 if discoverable else 0,
                    ),
                )
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return {"session_id": sid, "expires_at": exp, "duplicate": False, "status": "open"}

    def advertise_operator(self, caller_key: str, body: dict) -> dict:
        required = {"session_id", "op_service_key", "op_enc_key", "op_address", "display_name", "drivers", "max_input_bytes"}
        if set(body) != required:
            raise RelayError(400, "Invalid operator advertisement fields")
        sid = body["session_id"]
        op_sk = body["op_service_key"]
        op_ek = body["op_enc_key"]
        op_addr = str(body["op_address"])
        name = str(body["display_name"]).strip()[:64]
        drivers = body["drivers"]
        max_bytes = body["max_input_bytes"]
        if not (HEX64_RE.fullmatch(str(sid)) and HEX64_RE.fullmatch(str(op_sk)) and HEX64_RE.fullmatch(str(op_ek))):
            raise RelayError(400, "Malformed keys in advertisement")
        if not re.fullmatch(r"bcrt1q[a-z0-9]{38}", op_addr):
            raise RelayError(400, "Regtest address required")
        if not name or not re.fullmatch(r"[A-Za-z0-9 .,'_()\-]{1,64}", name):
            raise RelayError(400, "Invalid operator display name")
        valid_drivers = {"web", "history", "custody", "reuse", "collective"}
        if not isinstance(drivers, list) or not drivers or not set(drivers).issubset(valid_drivers):
            raise RelayError(400, "Invalid driver list")
        if type(max_bytes) is not int or not (1 <= max_bytes <= 1_048_576):
            raise RelayError(400, "Invalid max input bytes")
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if sess["operator_key"] != caller_key or sess["operator_enc_key"] != op_ek:
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Only the session operator may advertise")
                if not sess["discoverable"] or sess["closed_at"] is not None or sess["customer_key"] is not None:
                    conn.execute("ROLLBACK")
                    raise RelayError(409, "Session is not open for discovery")
                conn.execute(
                    """
                    INSERT INTO directory(
                        session_id, operator_key, op_service_key, op_enc_key, op_address,
                        display_name, drivers_json, max_input_bytes, expires_at, updated_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        display_name=excluded.display_name,
                        drivers_json=excluded.drivers_json,
                        max_input_bytes=excluded.max_input_bytes,
                        updated_at=excluded.updated_at
                    """,
                    (
                        sid,
                        caller_key,
                        op_sk,
                        op_ek,
                        op_addr,
                        name,
                        json.dumps(sorted(set(drivers))),
                        max_bytes,
                        sess["expires_at"],
                        now,
                    ),
                )
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return {"session_id": sid, "listed": True}

    def list_operators(self, driver: str | None = None) -> dict:
        now = self.now()
        if driver is not None and driver not in {"web", "history", "custody", "reuse", "collective"}:
            raise RelayError(400, "Unknown driver filter")
        with self._lock:
            conn = self._connect()
            try:
                self._prune(conn, now)
                rows = conn.execute(
                    """
                    SELECT d.session_id, d.operator_key, d.op_service_key, d.op_enc_key,
                           d.op_address, d.display_name, d.drivers_json, d.max_input_bytes, d.expires_at
                    FROM directory d
                    JOIN sessions s ON s.session_id = d.session_id
                    WHERE s.closed_at IS NULL AND s.customer_key IS NULL AND d.expires_at > ?
                    ORDER BY d.updated_at DESC
                    LIMIT 25
                    """,
                    (now,),
                ).fetchall()
            finally:
                conn.close()
        out = []
        for r in rows:
            drvs = json.loads(r["drivers_json"])
            if driver is None or driver in drvs:
                out.append(
                    {
                        "session_id": r["session_id"],
                        "op_transport_key": r["operator_key"],
                        "op_service_key": r["op_service_key"],
                        "op_enc_key": r["op_enc_key"],
                        "op_address": r["op_address"],
                        "display_name": r["display_name"],
                        "drivers": drvs,
                        "max_input_bytes": r["max_input_bytes"],
                        "expires_at": r["expires_at"],
                    }
                )
        return {"operators": out}

    def request_join(self, caller_key: str, sid: str, raw_body: bytes, body: dict) -> dict:
        if len(raw_body) > 32768:
            raise RelayError(413, "Join request too large")
        if set(body) != {"customer_enc_key", "hello_envelope"}:
            raise RelayError(400, "Invalid join request fields")
        cu_ek = body["customer_enc_key"]
        env = body["hello_envelope"]
        if not HEX64_RE.fullmatch(str(cu_ek)) or not isinstance(env, dict):
            raise RelayError(400, "Malformed join request")
        if env.get("session_id") != sid or env.get("sender_key") != caller_key or env.get("seq") != 1:
            raise RelayError(400, "Hello envelope header mismatch")
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if not sess["discoverable"] or sess["closed_at"] is not None:
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Session is not open for discovery join requests")
                if caller_key == sess["operator_key"]:
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Operator cannot join own session")
                if sess["customer_key"] is not None:
                    if sess["customer_key"] == caller_key and sess["customer_enc_key"] == cu_ek:
                        conn.execute("COMMIT")
                        return {"session_id": sid, "status": "approved", "operator_key": sess["operator_key"], "operator_enc_key": sess["operator_enc_key"]}
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Session already claimed by another customer")
                existing = conn.execute(
                    "SELECT 1 FROM pending_joins WHERE session_id=? AND customer_key=?", (sid, caller_key)
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT")
                    return {"session_id": sid, "status": "pending", "duplicate": True}
                count = conn.execute("SELECT COUNT(*) FROM pending_joins WHERE session_id=?", (sid,)).fetchone()[0]
                if count >= 5:
                    conn.execute("ROLLBACK")
                    raise RelayError(429, "Pending join request limit reached for this session")
                conn.execute(
                    """
                    INSERT INTO pending_joins(session_id, customer_key, customer_enc_key, hello_envelope_json, created_at, expires_at)
                    VALUES(?,?,?,?,?,?)
                    """,
                    (sid, caller_key, cu_ek, _encode(env).decode("utf-8"), now, min(sess["expires_at"], now + 1800)),
                )
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return {"session_id": sid, "status": "pending", "duplicate": False}

    def list_pending_joins(self, caller_key: str, sid: str) -> dict:
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if sess["operator_key"] != caller_key:
                    raise RelayError(403, "Only session operator may view pending joins")
                rows = conn.execute(
                    """
                    SELECT customer_key, customer_enc_key, hello_envelope_json, created_at, expires_at
                    FROM pending_joins WHERE session_id=? ORDER BY rowid ASC LIMIT 5
                    """,
                    (sid,),
                ).fetchall()
            finally:
                conn.close()
        return {
            "session_id": sid,
            "pending_joins": [
                {
                    "customer_key": r["customer_key"],
                    "customer_enc_key": r["customer_enc_key"],
                    "hello_envelope": json.loads(r["hello_envelope_json"]),
                    "created_at": r["created_at"],
                    "expires_at": r["expires_at"],
                }
                for r in rows
            ],
        }

    def approve_join(self, caller_key: str, sid: str, body: dict) -> dict:
        if set(body) != {"customer_key"} or not HEX64_RE.fullmatch(str(body["customer_key"])):
            raise RelayError(400, "Invalid customer_key")
        cu_key = body["customer_key"]
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if sess["operator_key"] != caller_key:
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Only session operator may approve pairing")
                if sess["closed_at"] is not None:
                    conn.execute("ROLLBACK")
                    raise RelayError(410, "Session is closed")
                if sess["customer_key"] is not None:
                    if sess["customer_key"] == cu_key:
                        conn.execute("COMMIT")
                        return {"session_id": sid, "approved": True, "duplicate": True}
                    conn.execute("ROLLBACK")
                    raise RelayError(409, "Session already paired with another customer")
                pj = conn.execute(
                    "SELECT * FROM pending_joins WHERE session_id=? AND customer_key=?", (sid, cu_key)
                ).fetchone()
                if pj is None:
                    conn.execute("ROLLBACK")
                    raise RelayError(404, "Pending join request not found or expired")
                conn.execute(
                    "UPDATE sessions SET customer_key=?, customer_enc_key=? WHERE session_id=?",
                    (cu_key, pj["customer_enc_key"], sid),
                )
                conn.execute("DELETE FROM directory WHERE session_id=?", (sid,))
                conn.execute("DELETE FROM pending_joins WHERE session_id=?", (sid,))
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return {"session_id": sid, "approved": True, "duplicate": False}

    def _get_session_or_error(self, conn: sqlite3.Connection, sid: str, now: int):
        if not HEX64_RE.fullmatch(sid):
            raise RelayError(400, "Invalid session_id")
        row = conn.execute("SELECT * FROM sessions WHERE session_id=?", (sid,)).fetchone()
        if row is None:
            raise RelayError(404, "Session not found or expired")
        if row["expires_at"] <= now:
            conn.execute("DELETE FROM sessions WHERE session_id=?", (sid,))
            raise RelayError(410, "Session expired")
        return row

    def join_session(self, caller_key: str, sid: str, body: dict) -> dict:
        if set(body) != {"join_token", "customer_enc_key"}:
            raise RelayError(400, "Invalid join payload")
        jt = body["join_token"]
        cu_ek = body["customer_enc_key"]
        if not (HEX64_RE.fullmatch(str(jt)) and HEX64_RE.fullmatch(str(cu_ek))):
            raise RelayError(400, "Malformed join credentials")
        jt_hash = _sha256_hex(jt.encode("ascii"))
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if sess["closed_at"] is not None:
                    conn.execute("ROLLBACK")
                    raise RelayError(410, "Session is closed")
                if caller_key == sess["operator_key"]:
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Operator cannot join as customer")
                import hmac

                if not hmac.compare_digest(jt_hash, sess["join_token_sha256"]):
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Invalid join token")
                if sess["customer_key"] is not None:
                    if sess["customer_key"] == caller_key and sess["customer_enc_key"] == cu_ek:
                        conn.execute("COMMIT")
                        return {
                            "session_id": sid,
                            "operator_key": sess["operator_key"],
                            "operator_enc_key": sess["operator_enc_key"],
                            "expires_at": sess["expires_at"],
                            "duplicate": True,
                        }
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Session already claimed by another customer key")
                conn.execute(
                    "UPDATE sessions SET customer_key=?, customer_enc_key=? WHERE session_id=?",
                    (caller_key, cu_ek, sid),
                )
                conn.execute("DELETE FROM directory WHERE session_id=?", (sid,))
                conn.execute("DELETE FROM pending_joins WHERE session_id=?", (sid,))
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return {
            "session_id": sid,
            "operator_key": sess["operator_key"],
            "operator_enc_key": sess["operator_enc_key"],
            "expires_at": sess["expires_at"],
            "duplicate": False,
        }

    def post_message(self, caller_key: str, sid: str, raw_body: bytes, body: dict) -> dict:
        if len(raw_body) > self.max_envelope_bytes:
            raise RelayError(413, "Envelope exceeds maximum allowed size")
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
        if set(body) != required:
            raise RelayError(400, "Invalid envelope fields")
        if body["v"] != 1 or body["session_id"] != sid or body["sender_key"] != caller_key:
            raise RelayError(400, "Envelope header mismatch")
        msg_id = body["msg_id"]
        seq = body["seq"]
        recipient = body["recipient_key"]
        eph_pub = body["eph_pub"]
        nonce_hex = body["nonce"]
        env_exp = body["expires_at"]
        sig_hex = body["sig"]
        if not (
            HEX64_RE.fullmatch(str(msg_id))
            and HEX64_RE.fullmatch(str(recipient))
            and HEX64_RE.fullmatch(str(eph_pub))
            and re.fullmatch(r"[0-9a-f]{24}", str(nonce_hex))
            and HEX128_RE.fullmatch(str(sig_hex))
        ):
            raise RelayError(400, "Malformed envelope metadata")
        if type(seq) is not int or not (1 <= seq <= 10_000):
            raise RelayError(400, "Invalid sequence number")
        if type(env_exp) is not int:
            raise RelayError(400, "Invalid envelope expiry")
        ct_bytes = _check_b64_size(body["ciphertext"], self.max_envelope_bytes)
        ct_hash = _sha256_hex(ct_bytes)
        canonical_env = _encode(body).decode("utf-8")
        byte_len = len(canonical_env.encode("utf-8"))
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if caller_key not in (sess["operator_key"], sess["customer_key"]):
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Caller not enrolled in session")
                expected_peer = (
                    sess["customer_key"] if caller_key == sess["operator_key"] else sess["operator_key"]
                )
                if expected_peer is None or recipient != expected_peer:
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Recipient not paired in session")
                if sess["closed_at"] is not None:
                    conn.execute("ROLLBACK")
                    raise RelayError(410, "Session is closed")
                # Check idempotency FIRST so safe retries succeed even near capacity or expiry edge.
                dup_id = conn.execute(
                    "SELECT cursor, seq, ciphertext_sha256, envelope_json FROM messages WHERE session_id=? AND sender_key=? AND msg_id=?",
                    (sid, caller_key, msg_id),
                ).fetchone()
                if dup_id is not None:
                    if dup_id["seq"] == seq and dup_id["envelope_json"] == canonical_env:
                        conn.execute("COMMIT")
                        return {"cursor": dup_id["cursor"], "msg_id": msg_id, "duplicate": True}
                    conn.execute("ROLLBACK")
                    raise RelayError(409, "Conflicting duplicate msg_id")
                dup_seq = conn.execute(
                    "SELECT cursor, msg_id, ciphertext_sha256 FROM messages WHERE session_id=? AND sender_key=? AND seq=?",
                    (sid, caller_key, seq),
                ).fetchone()
                if dup_seq is not None:
                    conn.execute("ROLLBACK")
                    raise RelayError(409, "Conflicting duplicate sequence number")
                if env_exp <= now or env_exp > sess["expires_at"]:
                    conn.execute("ROLLBACK")
                    raise RelayError(400, "Envelope expired or exceeds session TTL")
                if sess["msg_count"] + 1 > sess["max_messages"]:
                    conn.execute("ROLLBACK")
                    raise RelayError(429, "Session message limit reached")
                if sess["byte_count"] + byte_len > sess["max_bytes"]:
                    conn.execute("ROLLBACK")
                    raise RelayError(413, "Session byte budget exceeded")
                global_bytes = conn.execute(
                    "SELECT COALESCE(SUM(byte_count), 0) FROM sessions"
                ).fetchone()[0]
                if global_bytes + byte_len > self.max_global_bytes:
                    conn.execute("ROLLBACK")
                    raise RelayError(507, "Relay storage capacity reached")
                cur = conn.execute(
                    """
                    INSERT INTO messages(
                        session_id, msg_id, sender_key, recipient_key, seq, expires_at,
                        ciphertext_sha256, byte_len, envelope_json, created_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (sid, msg_id, caller_key, recipient, seq, env_exp, ct_hash, byte_len, canonical_env, now),
                )
                cursor = cur.lastrowid
                conn.execute(
                    "UPDATE sessions SET msg_count=msg_count+1, byte_count=byte_count+? WHERE session_id=?",
                    (byte_len, sid),
                )
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return {"cursor": cursor, "msg_id": msg_id, "duplicate": False}

    def fetch_messages(self, caller_key: str, sid: str, after: int, limit: int = 16) -> dict:
        if after < 0 or not (1 <= limit <= 32):
            raise RelayError(400, "Invalid cursor or limit")
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if caller_key not in (sess["operator_key"], sess["customer_key"]):
                    raise RelayError(403, "Caller not enrolled in session")
                rows = conn.execute(
                    """
                    SELECT cursor, envelope_json, created_at, expires_at
                    FROM messages
                    WHERE session_id=? AND recipient_key=? AND cursor>? AND expires_at>?
                    ORDER BY cursor ASC
                    LIMIT ?
                    """,
                    (sid, caller_key, after, now, limit),
                ).fetchall()
                messages = [
                    {
                        "cursor": r["cursor"],
                        "created_at": r["created_at"],
                        "envelope": json.loads(r["envelope_json"]),
                    }
                    for r in rows
                ]
                return {
                    "session_id": sid,
                    "status": "closed" if sess["closed_at"] else "open",
                    "expires_at": sess["expires_at"],
                    "peer_joined": sess["customer_key"] is not None,
                    "messages": messages,
                    "last_cursor": messages[-1]["cursor"] if messages else after,
                }
            finally:
                conn.close()

    def ack_messages(self, caller_key: str, sid: str, body: dict) -> dict:
        if set(body) != {"cursor"} or type(body["cursor"]) is not int or body["cursor"] < 0:
            raise RelayError(400, "Invalid ack cursor")
        cursor = body["cursor"]
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if caller_key == sess["operator_key"]:
                    new_cur = max(sess["op_acked_cursor"], cursor)
                    conn.execute("UPDATE sessions SET op_acked_cursor=? WHERE session_id=?", (new_cur, sid))
                elif caller_key == sess["customer_key"]:
                    new_cur = max(sess["cu_acked_cursor"], cursor)
                    conn.execute("UPDATE sessions SET cu_acked_cursor=? WHERE session_id=?", (new_cur, sid))
                else:
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Caller not enrolled in session")
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return {"session_id": sid, "acked_cursor": new_cur}

    def close_session(self, caller_key: str, sid: str) -> dict:
        now = self.now()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn, now)
                sess = self._get_session_or_error(conn, sid, now)
                if caller_key not in (sess["operator_key"], sess["customer_key"]):
                    conn.execute("ROLLBACK")
                    raise RelayError(403, "Caller not enrolled in session")
                if sess["closed_at"] is None:
                    conn.execute(
                        "UPDATE sessions SET closed_at=?, closed_by=? WHERE session_id=?",
                        (now, caller_key, sid),
                    )
                conn.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return {"session_id": sid, "status": "closed"}


def make_relay_handler(store: RelayStore):
    class RelayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def _reply(self, obj: dict, status: int = 200) -> None:
            raw = _encode(obj)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            if "Transfer-Encoding" in self.headers:
                raise RelayError(400, "Chunked transfer disallowed")
            cl = self.headers.get("Content-Length", "0")
            if not cl.isdecimal():
                raise RelayError(400, "Invalid Content-Length")
            size = int(cl)
            if size < 0 or size > DEFAULT_MAX_HTTP_BODY:
                raise RelayError(413, "Request body too large")
            return self.rfile.read(size) if size else b""

        def _dispatch(self, method: str) -> None:
            from urllib.parse import parse_qs, urlsplit

            split = urlsplit(self.path)
            path = split.path
            try:
                if method == "GET" and path == "/health":
                    return self._reply(store.health())
                body = self._read_body()
                caller = store.authenticate(method, self.path, self.headers, body)
                if method == "POST" and path == "/v1/sessions":
                    return self._reply(store.create_session(caller, _parse_json(body)))
                if method == "POST" and path == "/v1/operators/advertise":
                    return self._reply(store.advertise_operator(caller, _parse_json(body)))
                if method == "GET" and path == "/v1/operators":
                    qs = parse_qs(split.query, keep_blank_values=False)
                    drv = qs.get("driver", [None])[0]
                    return self._reply(store.list_operators(drv))
                m = re.fullmatch(
                    r"/v1/sessions/([0-9a-f]{64})/(join|request-join|pending-joins|approve-join|messages|ack|close)",
                    path,
                )
                if not m:
                    raise RelayError(404, "Unknown route")
                sid, sub = m.group(1), m.group(2)
                if method == "POST" and sub == "join":
                    return self._reply(store.join_session(caller, sid, _parse_json(body)))
                if method == "POST" and sub == "request-join":
                    return self._reply(store.request_join(caller, sid, body, _parse_json(body)))
                if method == "GET" and sub == "pending-joins":
                    return self._reply(store.list_pending_joins(caller, sid))
                if method == "POST" and sub == "approve-join":
                    return self._reply(store.approve_join(caller, sid, _parse_json(body)))
                if method == "POST" and sub == "messages":
                    return self._reply(store.post_message(caller, sid, body, _parse_json(body)))
                if method == "GET" and sub == "messages":
                    qs = parse_qs(split.query, keep_blank_values=False)
                    after_s = qs.get("after", ["0"])[0]
                    limit_s = qs.get("limit", ["16"])[0]
                    if not (after_s.isdecimal() and limit_s.isdecimal()):
                        raise RelayError(400, "Invalid query parameters")
                    return self._reply(store.fetch_messages(caller, sid, int(after_s), int(limit_s)))
                if method == "POST" and sub == "ack":
                    return self._reply(store.ack_messages(caller, sid, _parse_json(body)))
                if method == "POST" and sub == "close":
                    return self._reply(store.close_session(caller, sid))
                raise RelayError(405, "Method not allowed")
            except RelayError as err:
                self._reply({"error": err.message}, err.status)
            except Exception:
                self._reply({"error": "Relay internal error"}, 500)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

    return RelayHandler


def make_relay_server(
    db_path: Path,
    host: str = "127.0.0.1",
    port: int = 0,
    **store_kwargs,
) -> ThreadingHTTPServer:
    store = RelayStore(db_path, **store_kwargs)
    server = ThreadingHTTPServer((host, port), make_relay_handler(store))
    server.store = store
    server.url = f"http://{host}:{server.server_port}"
    return server


def main() -> None:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="AILEE Verify 2.6 blind relay (SQLite WAL)")
    ap.add_argument("db", type=Path, help="Path to SQLite state file")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--allow-operator", action="append", default=[])
    ap.add_argument("--max-sessions", type=int, default=DEFAULT_MAX_SESSIONS)
    ap.add_argument("--max-global-bytes", type=int, default=DEFAULT_MAX_GLOBAL_BYTES)
    ap.add_argument("--allow-non-loopback", action="store_true", help="Behind HTTPS reverse proxy or VPN only")
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "::1") and not args.allow_non_loopback:
        raise SystemExit("Refusing to bind non-loopback without --allow-non-loopback (use HTTPS proxy / VPN)")
    allow = set(args.allow_operator) if args.allow_operator else None
    if allow and not all(HEX64_RE.fullmatch(k) for k in allow):
        raise SystemExit("Operator keys must be 64 lowercase hex chars")
    server = make_relay_server(
        args.db,
        args.host,
        args.port,
        allowed_operators=allow,
        max_sessions=args.max_sessions,
        max_global_bytes=args.max_global_bytes,
    )
    print(f"AILEE blind relay listening on {server.url} (db: {args.db.resolve()})", flush=True)

    def _stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
