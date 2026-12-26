"""Explicit start/stop/status for Phase 48B local operator components.

Only the outbox-only v47 HTTPS transport server has a listener process.
Producers, witness signers, and the relying store are strictly offline
command-invoked components with no daemon, scheduler, or remote endpoint.
"""

from __future__ import annotations

import json
import os
import select
import secrets
import sys
import tempfile
from contextlib import contextmanager
import subprocess
import time
import threading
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
    check_lease_directory,
    encode_canonical_json,
    load_component_config,
    parse_strict_json,
    read_checked_file,
    require,
    require_non_root,
    sync_directory,
    validate_component,
    directory_lock,
    executable_snapshot,
    serialized,
    _validate_edge_tls,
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
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "lstart=,command="],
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
    require(rec.keys() in (_PID_FIELDS, _PID_FIELDS | {"nonce", "command_sha256"}), "ERR_OP_STATE_CORRUPT", "invalid server pid record fields")
    require(type(rec["pid"]) is int and 1 < rec["pid"] < 2**31, "ERR_OP_STATE_CORRUPT", "invalid pid")
    require(type(rec["lstart"]) is str and len(rec["lstart"]) > 0, "ERR_OP_STATE_CORRUPT", "invalid lstart")
    require(type(rec["generation"]) is int and rec["generation"] >= 1, "ERR_OP_STATE_CORRUPT", "invalid generation")
    if "nonce" in rec:
        for field in ("nonce", "command_sha256", "config_sha256", "interop_sha256"):
            value = rec[field]
            require(type(value) is str and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value),
                    "ERR_OP_STATE_CORRUPT")
        require(raw == encode_canonical_json(rec), "ERR_OP_STATE_CORRUPT")
    return rec


def _matches_server_process(rec: dict[str, Any]) -> bool:
    info = _query_process(rec["pid"])
    return (info is not None and info[0] == rec["lstart"]
            and rec.get("nonce") in info[1].split()
            and sha256_bytes(info[1].encode()).hex() == rec.get("command_sha256"))


def _leased(directory):
    try:
        with directory_lock(directory / "run", timeout=0):
            return False
    except OperatorError as exc:
        if exc.code != "ERR_OP_BUSY":
            raise
        return True


def is_server_running(directory: Path) -> bool:
    check_lease_directory(directory)
    rec = _read_pid_record(directory)
    if not _leased(directory):
        # Never signal a PID from a file. An old unguarded record for this
        # config needs explicit migration, even if ps is unavailable.
        if rec and "nonce" in rec:
            require(not _matches_server_process(rec), "ERR_OP_IDENTITY", "live process without lease")
        if rec and "nonce" not in rec:
            cfg, digest = load_component_config(directory)
            require(rec["config_sha256"] != digest and rec["interop_sha256"] != cfg["interop_sha256"],
                    "ERR_OP_IDENTITY", "ambiguous legacy process record")
        return False
    cfg, digest = load_component_config(directory)
    require(rec is not None and rec["config_sha256"] == digest
            and rec["endpoint"] == cfg["endpoint"] and rec["generation"] == cfg["generation"]
            and rec["interop_sha256"] == cfg["interop_sha256"] and _matches_server_process(rec),
            "ERR_OP_IDENTITY", "cannot establish listener ownership")
    return True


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
                err_tail = proc.stderr.read(4096) if proc.stderr is not None and proc.poll() is not None else b""
                code = "ERR_OP_START_FAILED"
                if err_tail:
                    try:
                        err_doc = json.loads(err_tail.decode("utf-8", errors="strict"))
                        if isinstance(err_doc, dict) and type(err_doc.get("error")) is str:
                            code = err_doc["error"]
                    except ValueError:
                        pass
                raise OperatorError("ERR_OP_START_FAILED", f"transport server exited early: {code}")
            continue
        chunk = os.read(proc.stdout.fileno(), 4096)
        if not chunk:
            err_tail = proc.stderr.read(4096) if proc.stderr is not None and proc.poll() is not None else b""
            code = "ERR_OP_START_FAILED"
            if err_tail:
                try:
                    err_doc = json.loads(err_tail.decode("utf-8", errors="strict"))
                    if isinstance(err_doc, dict) and type(err_doc.get("error")) is str:
                        code = err_doc["error"]
                except ValueError:
                    pass
            raise OperatorError("ERR_OP_START_FAILED", f"transport server closed stdout: {code}")
        buf.extend(chunk)
        require(len(buf) <= 4096, "ERR_OP_START_FAILED", "readiness line exceeded bound")
        nl = buf.find(b"\n")
        if nl != -1:
            return parse_strict_json(bytes(buf[:nl]), max_bytes=4096, code="ERR_OP_START_FAILED")


@contextmanager
def _server_program(directory, cfg):
    import cryptography
    deps = str(Path(cryptography.__file__).resolve().parents[1])
    command = _build_server_command(directory, cfg)
    with tempfile.TemporaryDirectory(prefix="ailee-serve-") as tmp:
        if command[0] != cfg['interop_bin'] and command[0] == sys.executable:
            # A Python program supplied by a test fixture, never selected by config.
            yield [tmp, deps, *command[1:]]
            return
        tls = directory / "tls"
        files = _validate_edge_tls(
            side="server", endpoint=cfg["endpoint"],
            server_ca_path=tls / "server-ca.pem", client_ca_path=tls / "client-ca.pem",
            server_ca_sha256=cfg["server_ca_sha256"], client_ca_sha256=cfg["client_ca_sha256"],
            server_spki_sha256=cfg["server_spki_sha256"], client_spki_sha256=cfg["client_spki_sha256"],
            leaf_cert_path=tls / "server.pem", leaf_key_path=tls / "server.key",
        )
        inputs = {"--server-key": files["key_raw"], "--server-cert": files["leaf_raw"],
                  "--client-ca": files["client_ca_raw"]}
        if cfg["bearer_token_enabled"]:
            inputs["--bearer-token-file"] = read_checked_file(tls / "bearer.token", 256, secret=True)[0]
        for option, data in inputs.items():
            file = Path(tmp) / option[2:]
            atomic_write_new_mode(file, data)
            command[command.index(option) + 1] = str(file)
        with executable_snapshot(cfg["interop_bin"], cfg["interop_sha256"], kind="interop") as (prefix, _):
            yield [str(Path(prefix[-1]).parent), deps, prefix[-1], *command[1:]]


@serialized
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
    check_lease_directory(directory)
    existing = _read_pid_record(directory)
    if existing is not None:
        if _matches_server_process(existing):
            raise OperatorError("ERR_OP_ALREADY_RUNNING", "transport server already running")
        raise OperatorError("ERR_OP_STALE_PID", "stale pid file present; inspect or run stop first")

    directory = directory.absolute()
    nonce = secrets.token_hex(32)
    with directory_lock(directory / "run", timeout=0) as lease, _server_program(directory, cfg) as program:
        cmd = [sys.executable, "-I", "-S", "-B", str(Path(__file__).with_name("_serve.py").absolute()),
               str(lease), cfg_sha, nonce, *program]
        require(load_component_config(directory)[1] == cfg_sha, "ERR_OP_CONFIG_CHANGED")
        proc = subprocess.Popen(
            cmd, cwd=directory, env={"PATH": _MIN_SAFE_ENV_PATH}, pass_fds=(lease,),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        )
        record_bytes = None
        try:
            ready = _read_readiness_line(proc, _START_TIMEOUT_S)
            host, port = _check_private_endpoint(cfg["endpoint"])
            require(ready == {"serving": True, "host": host, "port": port, "tls": "1.3-mtls"}
                    and ready["serving"] is True and type(ready["port"]) is int,
                    "ERR_OP_START_FAILED", "unexpected readiness")
            info = _query_process(proc.pid)
            require(info is not None and nonce in info[1].split(), "ERR_OP_START_FAILED", "unknown child")
            pid_rec = {
                "pid": proc.pid, "lstart": info[0], "nonce": nonce,
                "command_sha256": sha256_bytes(info[1].encode()).hex(),
                "endpoint": cfg["endpoint"], "generation": cfg["generation"],
                "config_sha256": cfg_sha, "interop_sha256": cfg["interop_sha256"],
            }
            record_bytes = encode_canonical_json(pid_rec)
            atomic_write_new_mode(_pid_path(directory), record_bytes)
            proc.stdin.write(sha256_bytes(record_bytes).hex().encode())
            proc.stdin.flush()
            ack = _read_readiness_line(proc, _START_TIMEOUT_S)
            require(ack == {"pid": proc.pid, "managed": nonce} and proc.poll() is None
                    and _matches_server_process(pid_rec) and _read_pid_record(directory) == pid_rec
                    and load_component_config(directory)[1] == cfg_sha, "ERR_OP_START_FAILED")
        except BaseException:
            if proc.poll() is None:
                proc.kill()  # Our direct, unreaped child only.
            proc.wait(timeout=5)
            if record_bytes is not None and _pid_path(directory).exists():
                if read_checked_file(_pid_path(directory), MAX_CONFIG_BYTES, secret=True)[0] == record_bytes:
                    _pid_path(directory).unlink()
                    sync_directory(directory / "run")
            raise
        finally:
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                pipe.close()
    threading.Thread(target=proc.wait, daemon=True).start()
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


@serialized
def stop_component(directory: Path) -> dict[str, Any]:
    """Revoke the exact local lease. Never send a signal based on a PID file."""
    require_non_root()
    cfg, digest = load_component_config(directory)
    result = {"role": cfg["role"], "node_id": cfg["node_id"], "config_sha256": digest, **_base_epistemics()}
    if cfg["role"] != "server":
        return {**result, "stopped": True, "listener": False}
    running = is_server_running(directory)
    rec = _read_pid_record(directory)
    if rec is not None:
        require(rec == _read_pid_record(directory), "ERR_OP_IDENTITY")
        _pid_path(directory).unlink()
    sync_directory(directory / "run")
    # Also waits for a prior interrupted stop. Missing records with live
    # leases cannot be reported as successful stops.
    with directory_lock(directory / "run", timeout=_STOP_TIMEOUT_S):
        require(_read_pid_record(directory) is None, "ERR_OP_IDENTITY")
    return {**result, "stopped": True, "already_stopped": not running,
            "pid": rec["pid"] if running else None, "stale_pid_cleared": rec is not None and not running}


@serialized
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
    pid = None
    pid_stale = False
    if role == "server":
        try:
            running = is_server_running(directory)
            rec = _read_pid_record(directory)
            pid_stale = rec is not None and not running
            if running:
                require(rec is not None, "ERR_OP_IDENTITY")
                pid = rec["pid"]
        except OperatorError as exc:
            valid = False
            validation_error = validation_error or exc.code
            running = None  # Explicitly unknown.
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
