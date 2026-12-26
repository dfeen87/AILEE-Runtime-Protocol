"""Explicit start/stop/status for Phase 48B local operator components.

Only the outbox-only v47 HTTPS transport server has a listener process.
Producers, witness signers, and the relying store are strictly offline
command-invoked components with no daemon, scheduler, or remote endpoint.
"""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from ailee_interop.crypto import sha256_bytes

from .components import (
    MAX_CONFIG_BYTES,
    OperatorError,
    _MIN_SAFE_ENV_PATH,
    _base_epistemics,
    _check_private_endpoint,
    atomic_write_new_mode,
    check_private_dir,
    encode_canonical_json,
    load_component_config,
    parse_strict_json,
    read_checked_file,
    require,
    require_non_root,
    sync_directory,
    validate_component,
)

PID_FILE_NAME = "server.pid.json"
_PID_FIELDS = frozenset({"pid", "lstart", "endpoint", "generation", "config_sha256", "interop_sha256"})
_START_TIMEOUT_S = 5.0
_STOP_TIMEOUT_S = 5.0


def _pid_path(directory: Path) -> Path:
    return directory / "run" / PID_FILE_NAME


def _query_process(pid: int) -> tuple[str, str] | None:
    if type(pid) is not int or pid <= 1:
        return None
    try:
        proc = subprocess.run(
            ["/bin/ps", "-p", str(pid), "-o", "lstart=,command="],
            env={"PATH": _MIN_SAFE_ENV_PATH},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    line = proc.stdout.decode("utf-8", errors="replace").strip()
    if not line:
        return None
    # macOS/Linux `lstart` is 5 whitespace-separated fields (e.g. Sat Dec 26 10:00:57 2026).
    parts = line.split(None, 5)
    if len(parts) < 6:
        return None
    return " ".join(parts[:5]), parts[5]


def _read_pid_record(directory: Path) -> dict[str, Any] | None:
    path = _pid_path(directory)
    if not path.exists() and not path.is_symlink():
        return None
    raw, _ = read_checked_file(path, MAX_CONFIG_BYTES, secret=True, code="ERR_OP_STATE_CORRUPT")
    rec = parse_strict_json(raw, max_bytes=MAX_CONFIG_BYTES, code="ERR_OP_STATE_CORRUPT")
    require(rec.keys() == _PID_FIELDS, "ERR_OP_STATE_CORRUPT", "invalid server pid record fields")
    require(type(rec["pid"]) is int and rec["pid"] > 1, "ERR_OP_STATE_CORRUPT", "invalid pid")
    require(type(rec["lstart"]) is str and len(rec["lstart"]) > 0, "ERR_OP_STATE_CORRUPT", "invalid lstart")
    require(type(rec["generation"]) is int and rec["generation"] >= 1, "ERR_OP_STATE_CORRUPT", "invalid generation")
    return rec


def _matches_server_process(rec: dict[str, Any]) -> bool:
    info = _query_process(rec["pid"])
    if info is None:
        return False
    lstart, command = info
    return lstart == rec["lstart"] and "transport-serve" in command


def is_server_running(directory: Path) -> bool:
    rec = _read_pid_record(directory)
    return rec is not None and _matches_server_process(rec)


def _build_server_command(directory: Path, cfg: dict[str, Any]) -> list[str]:
    host, port = _check_private_endpoint(cfg["endpoint"])
    tls_dir = directory / "tls"
    cmd = [
        cfg["interop_bin"], "history", "transport-serve",
        "--enable-transport",
        "--host", host,
        "--port", str(port),
        "--outbox-dir", str(directory / "outbox"),
        "--server-cert", str(tls_dir / "server.pem"),
        "--server-key", str(tls_dir / "server.key"),
        "--client-ca", str(tls_dir / "client-ca.pem"),
        "--allowed-client-spki-sha256", cfg["client_spki_sha256"],
    ]
    if cfg["bearer_token_enabled"]:
        cmd.extend(["--bearer-token-file", str(tls_dir / "bearer.token")])
    return cmd


def _read_readiness_line(proc: subprocess.Popen[bytes], timeout_s: float) -> dict[str, Any]:
    assert proc.stdout is not None
    deadline = time.monotonic() + timeout_s
    buf = bytearray()
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise OperatorError("ERR_OP_START_TIMEOUT", "server did not emit readiness within deadline")
        ready, _, _ = select.select([proc.stdout], [], [], min(0.1, left))
        if not ready:
            if proc.poll() is not None:
                err_tail = proc.stderr.read(4096) if proc.stderr is not None else b""
                code = "ERR_OP_START_FAILED"
                if err_tail:
                    try:
                        err_doc = json.loads(err_tail.decode("utf-8", errors="strict"))
                        if type(err_doc.get("error")) is str:
                            code = err_doc["error"]
                    except ValueError:
                        pass
                raise OperatorError("ERR_OP_START_FAILED", f"transport server exited early: {code}")
            continue
        chunk = os.read(proc.stdout.fileno(), 4096)
        if not chunk:
            err_tail = proc.stderr.read(4096) if proc.stderr is not None else b""
            code = "ERR_OP_START_FAILED"
            if err_tail:
                try:
                    err_doc = json.loads(err_tail.decode("utf-8", errors="strict"))
                    if type(err_doc.get("error")) is str:
                        code = err_doc["error"]
                except ValueError:
                    pass
            raise OperatorError("ERR_OP_START_FAILED", f"transport server closed stdout: {code}")
        buf.extend(chunk)
        require(len(buf) <= 4096, "ERR_OP_START_FAILED", "readiness line exceeded bound")
        nl = buf.find(b"\n")
        if nl != -1:
            return parse_strict_json(bytes(buf[:nl]), max_bytes=4096, code="ERR_OP_START_FAILED")


def start_component(
    directory: Path,
    *,
    authorize_start: bool,
    expected_generation: int,
) -> dict[str, Any]:
    """Explicitly start a configured, enabled outbox-only transport server."""
    require_non_root()
    cfg, cfg_sha = load_component_config(directory)
    if cfg["role"] != "server":
        raise OperatorError(
            "ERR_OP_NO_DAEMON",
            f"role '{cfg['role']}' has no background daemon, listener, scheduler, or remote-signing endpoint",
        )
    require(authorize_start is True, "ERR_OP_START_REFUSED", "explicit --authorize-start is required")
    require(cfg["enabled"] is True, "ERR_OP_DISABLED", "component is disabled by default; explicitly enable before start")
    require(
        type(expected_generation) is int and cfg["generation"] == expected_generation,
        "ERR_OP_GENERATION_MISMATCH",
        "expected_generation does not match current config",
    )
    validate_component(directory, expected_role="server")
    check_private_dir(directory / "run")
    existing = _read_pid_record(directory)
    if existing is not None:
        if _matches_server_process(existing):
            raise OperatorError("ERR_OP_ALREADY_RUNNING", "transport server already running")
        raise OperatorError("ERR_OP_STALE_PID", "stale pid file present; inspect or run stop first")

    cmd = _build_server_command(directory, cfg)
    proc = subprocess.Popen(
        cmd,
        cwd=directory,
        env={"PATH": _MIN_SAFE_ENV_PATH},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        ready = _read_readiness_line(proc, _START_TIMEOUT_S)
        require(ready.get("serving") is True and ready.get("tls") == "1.3-mtls", "ERR_OP_START_FAILED", "unexpected readiness payload")
        proc_info = _query_process(proc.pid)
        require(proc_info is not None, "ERR_OP_START_FAILED", "unable to confirm server process identity")
        lstart, _ = proc_info
        pid_rec = {
            "pid": proc.pid,
            "lstart": lstart,
            "endpoint": cfg["endpoint"],
            "generation": cfg["generation"],
            "config_sha256": cfg_sha,
            "interop_sha256": cfg["interop_sha256"],
        }
        atomic_write_new_mode(_pid_path(directory), encode_canonical_json(pid_rec), 0o600)
    except BaseException:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        raise
    finally:
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()

    return {
        "started": True,
        "role": "server",
        "node_id": cfg["node_id"],
        "pid": proc.pid,
        "endpoint": cfg["endpoint"],
        "tls": "1.3-mtls",
        "generation": cfg["generation"],
        "config_sha256": cfg_sha,
        "outbox_only": True,
        **_base_epistemics(),
    }


def stop_component(directory: Path) -> dict[str, Any]:
    """Stop a running outbox-only transport server verified by PID + start time."""
    require_non_root()
    cfg, cfg_sha = load_component_config(directory)
    if cfg["role"] != "server":
        return {
            "stopped": True,
            "role": cfg["role"],
            "node_id": cfg["node_id"],
            "listener": False,
            "note": "no background service for this role",
            **_base_epistemics(),
        }
    check_private_dir(directory / "run")
    path = _pid_path(directory)
    rec = _read_pid_record(directory)
    if rec is None:
        return {
            "stopped": True,
            "already_stopped": True,
            "role": "server",
            "node_id": cfg["node_id"],
            "config_sha256": cfg_sha,
            **_base_epistemics(),
        }
    if not _matches_server_process(rec):
        path.unlink(missing_ok=True)
        sync_directory(path.parent)
        return {
            "stopped": True,
            "already_stopped": True,
            "stale_pid_cleared": True,
            "role": "server",
            "node_id": cfg["node_id"],
            "config_sha256": cfg_sha,
            **_base_epistemics(),
        }
    try:
        os.kill(rec["pid"], signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + _STOP_TIMEOUT_S
    while time.monotonic() < deadline:
        if not _matches_server_process(rec):
            path.unlink(missing_ok=True)
            sync_directory(path.parent)
            return {
                "stopped": True,
                "already_stopped": False,
                "role": "server",
                "node_id": cfg["node_id"],
                "pid": rec["pid"],
                "config_sha256": cfg_sha,
                **_base_epistemics(),
            }
        time.sleep(0.05)
    raise OperatorError("ERR_OP_STOP_TIMEOUT", "server did not exit after SIGTERM; pid file retained")


def status_component(directory: Path, *, check_binaries: bool = True) -> dict[str, Any]:
    """Read-only status check; never creates state, starts listeners, or calls the network."""
    require_non_root()
    cfg, cfg_sha = load_component_config(directory)
    role = cfg["role"]
    valid = True
    validation_error: str | None = None
    details: dict[str, Any] = {}
    try:
        res = validate_component(directory, check_binaries=check_binaries)
        for key in ("history_id", "local_event_count", "unresolved_hold", "endpoint", "outbox_packages", "signed_count", "signed_head", "peers"):
            if key in res:
                details[key] = res[key]
    except OperatorError as exc:
        valid = False
        validation_error = exc.code

    running = False
    pid: int | None = None
    pid_stale = False
    if role == "server":
        try:
            rec = _read_pid_record(directory)
        except OperatorError as exc:
            valid = False
            validation_error = validation_error or exc.code
            rec = None
        if rec is not None:
            if _matches_server_process(rec):
                running = True
                pid = rec["pid"]
            else:
                pid_stale = True

    return {
        "role": role,
        "node_id": cfg["node_id"],
        "enabled": cfg["enabled"],
        "generation": cfg["generation"],
        "config_sha256": cfg_sha,
        "validation_ok": valid,
        "validation_error": validation_error,
        "running": running,
        "pid": pid,
        "pid_stale": pid_stale,
        "listener": running,
        "scheduler_installed": False,
        "network_calls": 0,
        "details": details,
        **_base_epistemics(),
    }
