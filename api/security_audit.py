"""
Security Audit Logger for AILEE-Core
Logs all security-sensitive operations for compliance and forensics
"""

import errno
import fcntl
import hashlib
import json
import logging
import os
import stat
import tempfile
from threading import Lock
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from enum import Enum
from pathlib import Path


class AuditEventType(Enum):
    """Types of security-sensitive events to audit"""
    # Authentication events
    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    AUTH_LOGOUT = "auth_logout"
    
    # API access
    API_KEY_CREATED = "api_key_created"
    API_KEY_REVOKED = "api_key_revoked"
    API_KEY_USED = "api_key_used"
    
    # Configuration changes
    CONFIG_CHANGED = "config_changed"
    CONFIG_LOADED = "config_loaded"
    
    # Key operations
    KEY_GENERATED = "key_generated"
    KEY_LOADED = "key_loaded"
    KEY_BACKUP = "key_backup"
    KEY_ROTATION = "key_rotation"
    KEY_SIGNING = "key_signing"
    
    # Bitcoin RPC operations
    RPC_CONNECTION = "rpc_connection"
    RPC_FAILURE = "rpc_failure"
    RPC_FAILOVER = "rpc_failover"
    
    # Transaction operations
    TX_BROADCAST = "tx_broadcast"
    TX_SIGNED = "tx_signed"
    TX_FAILED = "tx_failed"
    
    # Federation operations
    FEDERATION_QUORUM_REACHED = "federation_quorum_reached"
    FEDERATION_SIGNING = "federation_signing"
    FEDERATION_MEMBER_CHANGE = "federation_member_change"
    
    # L2 state operations
    L2_STATE_SNAPSHOT = "l2_state_snapshot"
    L2_STATE_ANCHORED = "l2_state_anchored"
    L2_STATE_VERIFIED = "l2_state_verified"
    
    # Peg-in/Peg-out operations
    PEG_IN_INITIATED = "peg_in_initiated"
    PEG_IN_CONFIRMED = "peg_in_confirmed"
    PEG_OUT_REQUESTED = "peg_out_requested"
    PEG_OUT_EXECUTED = "peg_out_executed"
    PEG_OUT_REJECTED = "peg_out_rejected"
    
    # Security events
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    ACCESS_DENIED = "access_denied"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    
    # System events
    SYSTEM_STARTUP = "system_startup"
    SYSTEM_SHUTDOWN = "system_shutdown"
    EMERGENCY_HALT = "emergency_halt"


class AuditEventSeverity(Enum):
    """Severity levels for audit events"""
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


_GENESIS_HASH = "0" * 64
_MAX_RECORD_BYTES = 1024 * 1024
_LOG = logging.getLogger(__name__)


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate key in audit record: {key}")
        obj[key] = value
    return obj


def _canonical_json(entry, *, legacy=False):
    separators = None if legacy else (",", ":")
    return json.dumps(entry, sort_keys=True, separators=separators, default=str, allow_nan=False).encode("utf-8")


def _checksum(entry, *, legacy=False):
    fields = {key: value for key, value in entry.items() if key != "hash"}
    return hashlib.sha256(_canonical_json(fields, legacy=legacy)).hexdigest()


def _check_file(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise ValueError("Audit log must be a regular, singly linked, owner-controlled file")
    return info


def _open_log(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        _check_file(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


class SecurityAuditLogger:
    """Durable JSON-lines audit log with an optional unkeyed checksum chain.

    A trusted file owner and directory protect the log. The chain detects
    inconsistent records and does not authenticate a rewritten file or a
    truncated suffix against an independent checkpoint.
    """

    def __init__(
        self,
        log_file: str = "/var/log/ailee/security-audit.log",
        enable_console: bool = False,
        enable_hash_chain: bool = True,
        allow_tmp_fallback: Optional[bool] = None,
    ):
        self.log_file = Path(log_file)
        self.enable_console = enable_console
        self.enable_hash_chain = enable_hash_chain
        self._identity = None
        self._verified_offset = 0
        self._verified_mtime_ns = None
        self._last_hash = _GENESIS_HASH
        self._legacy_allowed = True
        self._failed = False
        if allow_tmp_fallback is None:
            allow_tmp_fallback = os.getenv("AILEE_ALLOW_AUDIT_TMP_FALLBACK", "0") == "1"
        try:
            self.log_file.parent.mkdir(parents=True, exist_ok=True)
            fd = _open_log(self.log_file, os.O_RDWR | os.O_APPEND | os.O_CREAT)
        except OSError as exc:
            if not allow_tmp_fallback or exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
                raise
            fallback_dir = Path(tempfile.mkdtemp(prefix="ailee-security-audit-", dir="/tmp"))
            self.log_file = fallback_dir / "audit.jsonl"
            _LOG.warning("Using explicitly enabled temporary audit log at %s", self.log_file)
            fd = _open_log(self.log_file, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL)
        try:
            info = _check_file(fd)
            self._identity = (info.st_dev, info.st_ino)
            directory_fd = os.open(self.log_file.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            os.close(fd)
        # The startup append validates all existing records under the writer lock.
        self.log_event(
            AuditEventType.SYSTEM_STARTUP,
            AuditEventSeverity.INFO,
            "Security audit logging initialized",
            metadata={"log_file": str(self.log_file)},
        )

    def _validate_records(self, stream, previous_hash, legacy_allowed):
        while (line := stream.readline(_MAX_RECORD_BYTES + 1)):
            if len(line) > _MAX_RECORD_BYTES or not line.endswith(b"\n"):
                raise ValueError("Oversized or incomplete security audit record")
            entry = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_object)
            if not isinstance(entry, dict):
                raise ValueError("Invalid security audit record")
            if not self.enable_hash_chain:
                if {"previous_hash", "hash", "hash_version"} & entry.keys():
                    raise ValueError("Cannot append an unchained record to a chained audit log")
                continue
            if entry.get("previous_hash") != previous_hash:
                raise ValueError("Security audit history checksum link mismatch")
            stored = entry.get("hash")
            version = entry.get("hash_version")
            if "hash_version" in entry and (type(version) is not int or version != 2):
                raise ValueError("Unsupported security audit checksum version")
            if stored == _checksum(entry):
                legacy_allowed = False
            elif not ("hash_version" not in entry and legacy_allowed and stored == _checksum(entry, legacy=True)):
                raise ValueError("Security audit history record checksum mismatch")
            previous_hash = stored
        return previous_hash, legacy_allowed

    def log_event(
        self,
        event_type: AuditEventType,
        severity: AuditEventSeverity,
        message: str,
        user: Optional[str] = None,
        ip_address: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type.value,
            "severity": severity.value,
            "message": message,
            "user": user,
            "ip_address": ip_address,
            "metadata": metadata or {},
        }

        fd = _open_log(self.log_file, os.O_RDWR | os.O_APPEND)
        with os.fdopen(fd, "rb") as stream:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if self._failed:
                raise OSError("Audit writer requires recovery after a failed rollback")
            info = _check_file(fd)
            if (info.st_dev, info.st_ino) != self._identity or info.st_size < self._verified_offset:
                raise ValueError("Audit file was replaced or truncated")
            same_size_changed = (info.st_size == self._verified_offset
                                 and info.st_mtime_ns != self._verified_mtime_ns)
            if same_size_changed:
                previous_hash, legacy_allowed = _GENESIS_HASH, True
            else:
                stream.seek(self._verified_offset)
                previous_hash, legacy_allowed = self._last_hash, self._legacy_allowed
            previous_hash, legacy_allowed = self._validate_records(stream, previous_hash, legacy_allowed)
            if self.enable_hash_chain:
                entry["previous_hash"] = previous_hash
                entry["hash_version"] = 2
                entry["hash"] = _checksum(entry)
            record = _canonical_json(entry) + b"\n"
            if len(record) > _MAX_RECORD_BYTES:
                raise ValueError("Security audit event exceeds the record byte limit")
            try:
                remaining = memoryview(record)
                while remaining:
                    written = os.write(fd, remaining)
                    if written <= 0:
                        raise OSError("Short security audit write")
                    remaining = remaining[written:]
                os.fsync(fd)
            except OSError:
                try:
                    os.ftruncate(fd, info.st_size)
                    os.fsync(fd)
                except OSError as rollback_error:
                    self._failed = True
                    raise OSError("Security audit append and rollback could not be made durable") from rollback_error
                raise
            self._verified_offset = info.st_size + len(record)
            self._verified_mtime_ns = os.fstat(fd).st_mtime_ns
            self._last_hash = entry.get("hash", previous_hash)
            self._legacy_allowed = legacy_allowed and not self.enable_hash_chain

        if self.enable_console:
            _LOG.log(getattr(logging, severity.name), "%s", record.decode("utf-8").rstrip("\n"))

    def verify_integrity(self, log_file: Optional[str] = None) -> bool:
        """Validate every link from genesis under a shared file lock."""
        if not self.enable_hash_chain:
            raise ValueError("Hash chain not enabled")
        path = Path(log_file) if log_file else self.log_file
        try:
            fd = _open_log(path, os.O_RDONLY)
            with os.fdopen(fd, "rb") as stream:
                fcntl.flock(fd, fcntl.LOCK_SH)
                self._validate_records(stream, _GENESIS_HASH, True)
            return True
        except (OSError, ValueError):
            return False


_audit_logger: Optional[SecurityAuditLogger] = None
_audit_logger_lock = Lock()


def get_audit_logger(log_file: str = "/var/log/ailee/security-audit.log") -> SecurityAuditLogger:
    """Get the process-wide audit writer."""
    global _audit_logger
    with _audit_logger_lock:
        if _audit_logger is None:
            _audit_logger = SecurityAuditLogger(log_file=log_file)
        return _audit_logger


def audit_log(
    event_type: AuditEventType,
    message: str,
    severity: AuditEventSeverity = AuditEventSeverity.INFO,
    **kwargs
):
    """
    Convenience function to log audit event
    
    Args:
        event_type: Type of event
        message: Human-readable message
        severity: Severity level
        **kwargs: Additional arguments (user, ip_address, metadata)
    """
    logger = get_audit_logger()
    logger.log_event(
        event_type=event_type,
        severity=severity,
        message=message,
        **kwargs
    )


# Example usage
if __name__ == "__main__":
    # Initialize logger
    logger = SecurityAuditLogger(
        log_file="/tmp/ailee-audit-test.log",
        enable_console=True
    )
    
    # Log various events
    logger.log_event(
        event_type=AuditEventType.AUTH_SUCCESS,
        severity=AuditEventSeverity.INFO,
        message="User logged in successfully",
        user="admin",
        ip_address="192.168.1.100"
    )
    
    logger.log_event(
        event_type=AuditEventType.TX_BROADCAST,
        severity=AuditEventSeverity.INFO,
        message="Bitcoin transaction broadcasted",
        user="system",
        metadata={
            "txid": "abc123...",
            "amount_btc": 0.5,
            "destination": "bc1q..."
        }
    )
    
    logger.log_event(
        event_type=AuditEventType.RATE_LIMIT_EXCEEDED,
        severity=AuditEventSeverity.WARNING,
        message="Rate limit exceeded",
        ip_address="10.0.0.5",
        metadata={"endpoint": "/api/peg-out", "attempts": 150}
    )
    
    # Verify integrity
    print(f"\nLog integrity check: {logger.verify_integrity()}")
