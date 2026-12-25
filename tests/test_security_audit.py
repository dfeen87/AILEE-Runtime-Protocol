import json
import errno
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from api import security_audit as audit


def _append(logger, message):
    logger.log_event(audit.AuditEventType.AUTH_SUCCESS, audit.AuditEventSeverity.INFO, message)


def test_tampering_fails_startup_and_integrity_without_writing_diagnostics(tmp_path):
    path = tmp_path / "audit.jsonl"
    logger = audit.SecurityAuditLogger(str(path))
    _append(logger, "second record")
    historical = path.read_text().replace("logging initialized", "logging altered")
    path.write_text(historical)
    assert not logger.verify_integrity()
    with pytest.raises(ValueError, match="checksum mismatch"):
        audit.SecurityAuditLogger(str(path))
    assert path.read_text() == historical


def test_legacy_spacing_is_validated_before_versioned_restart_append(tmp_path):
    path = tmp_path / "audit.jsonl"
    entry = {
        "timestamp": "2025-01-01T00:00:00Z",
        "event_type": "system_startup",
        "severity": "info",
        "message": "legacy",
        "user": None,
        "ip_address": None,
        "metadata": {},
        "previous_hash": "0" * 64,
    }
    entry["hash"] = audit._checksum(entry, legacy=True)
    path.write_text(json.dumps(entry) + "\n")
    logger = audit.SecurityAuditLogger(str(path))
    _append(audit.SecurityAuditLogger(str(path)), "after restart")
    assert logger.verify_integrity()
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert [row.get("hash_version") for row in records] == [None, 2, 2, 2]
    assert records[1]["previous_hash"] == entry["hash"]


@pytest.mark.parametrize("failure", ["partial_write", "fsync"])
def test_failed_append_rolls_back_and_propagates(tmp_path, monkeypatch, failure):
    path = tmp_path / "audit.jsonl"
    logger = audit.SecurityAuditLogger(str(path))
    original = path.read_bytes()
    with monkeypatch.context() as patch:
        if failure == "partial_write":
            write = os.write
            writes = iter((True, False))

            def short_write(fd, payload):
                if next(writes):
                    return write(fd, payload[:11])
                raise OSError("simulated write failure")

            patch.setattr(os, "write", short_write)
        else:
            fsync = os.fsync
            attempts = iter((False, True))

            def failed_fsync(fd):
                if not next(attempts):
                    raise OSError("simulated fsync failure")
                fsync(fd)

            patch.setattr(os, "fsync", failed_fsync)
        with pytest.raises(OSError, match="simulated"):
            _append(logger, "should not be recorded")
    assert path.read_bytes() == original
    _append(logger, "retry")
    assert logger.verify_integrity()


def test_parallel_writers_have_one_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    first = audit.SecurityAuditLogger(str(path))
    second = audit.SecurityAuditLogger(str(path))
    script = """
import sys
from api.security_audit import AuditEventType, AuditEventSeverity, SecurityAuditLogger
logger = SecurityAuditLogger(sys.argv[1])
for count in range(15):
    logger.log_event(AuditEventType.AUTH_SUCCESS, AuditEventSeverity.INFO, f"process {count}")
"""
    process = subprocess.Popen([sys.executable, "-c", script, str(path)])
    try:
        with ThreadPoolExecutor(max_workers=6) as workers:
            list(workers.map(lambda i: _append(first if i % 2 else second, f"thread {i}"), range(40)))
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
    assert first.verify_integrity()
    assert len(path.read_text().splitlines()) == 58


def test_rejects_unsafe_audit_paths_even_with_fallback_enabled(tmp_path):
    target = tmp_path / "target"
    target.write_text("unchanged")
    for kind in ("symbolic", "hard", "fifo", "writable"):
        path = tmp_path / kind
        if kind == "symbolic":
            path.symlink_to(target)
        elif kind == "hard":
            os.link(target, path)
        elif kind == "fifo":
            os.mkfifo(path)
        else:
            path.touch()
            path.chmod(0o666)
        with pytest.raises((ValueError, OSError)):
            audit.SecurityAuditLogger(str(path), allow_tmp_fallback=True)
    assert target.read_text() == "unchanged"


def test_opt_in_fallback_uses_new_private_directory(tmp_path, monkeypatch):
    unavailable = tmp_path / "unavailable" / "audit.jsonl"
    safe_dir = tmp_path / "safe-private-directory"
    safe_dir.mkdir(mode=0o700)
    mkdir = Path.mkdir
    mkdtemp = audit.tempfile.mkdtemp

    def deny_configured_dir(path, *args, **kwargs):
        if path == unavailable.parent:
            raise PermissionError(errno.EACCES, "simulated permission failure")
        return mkdir(path, *args, **kwargs)

    def private_tempdir(*, prefix, dir):
        assert dir == "/tmp"
        return mkdtemp(prefix=prefix, dir=safe_dir)

    monkeypatch.setattr(Path, "mkdir", deny_configured_dir)
    monkeypatch.setattr(audit.tempfile, "mkdtemp", private_tempdir)
    with pytest.raises(PermissionError):
        audit.SecurityAuditLogger(str(unavailable))
    logger = audit.SecurityAuditLogger(str(unavailable), allow_tmp_fallback=True)
    assert logger.log_file.parent.parent == safe_dir
    assert logger.log_file.parent.stat().st_mode & 0o777 == 0o700
    assert logger.log_file.stat().st_mode & 0o777 == 0o600
    assert logger.verify_integrity()
