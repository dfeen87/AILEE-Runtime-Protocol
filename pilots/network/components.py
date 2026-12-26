"""Additive Phase 48B independently installable operator components.

Manages isolated local setup, offline validation, explicit enable/disable
generations, and artifact verification for the fixed 48A topology:
producers A/B (runtime only, offline root custody), separate outbox-only
v47 HTTPS transport servers, and W's separate witness signers and relying-party store.

No network daemon, scheduler, remote-signing endpoint, automatic peer trust,
or direct peer execution authority is introduced here. External rollback
protection, durable fencing, and recurring synchronization remain explicitly
blocked for Phases 48C/48D.
"""

from __future__ import annotations

import base64
import csv
import datetime as dt
import fcntl
import io
import sys
from contextlib import contextmanager
from functools import wraps
import errno
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

from ailee_interop.crypto import sha256_bytes
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

from pilots.execution_history import operator, producer, profile as h, witness
from pilots.interchange import contract, transport
from pilots.network import topology
from pilots.network._sdk import SDK_TREE
from pilots.runtime_execution import auth_profile, catalog_operator

COMPONENT_VERSION = "ailee-operator-component/1"
CUSTODY_VERSION = "ailee-offline-root-custody/1"
ROLES = ("producer", "server", "witness", "relying")

REQUIRED_INTEROP_VERSION = "ailee-interop 1.1.0"
REQUIRED_VERIFIER_VERSION = "ailee-verify 1.2.0"
SUPPORTED_NODE_MAJORS = frozenset((20, 22, 24, 26))

MAX_CONFIG_BYTES = 8192
MAX_GENERATION = 2**31 - 1
MAX_REASON_LEN = 160
MAX_SUBPROC_TIMEOUT_S = 20.0
MAX_STDOUT_BYTES = contract.MAX_VERIFIER_STDOUT_BYTES
MAX_STDERR_BYTES = contract.MAX_VERIFIER_STDERR_BYTES
_MIN_SAFE_ENV_PATH = "/usr/bin:/bin"

BLOCKED_STATUS: dict[str, str] = {
    "external_rollback_protection": "blocked_48c_48d",
    "fencing": "blocked_48c_48d",
    "recurring_sync": "blocked_48c_48d",
}

_PRODUCER_FIELDS = frozenset({
    "version", "role", "node_id", "enabled", "generation",
    "history_id", "history_profile", "epoch", "trust_sha256", "policy_digest",
    "root_pub_hex", "issuer_pub_hex", "executor_pub_hex",
    "interop_bin", "interop_sha256", "verifier_bin", "verifier_sha256",
    "node_bin", "node_sha256",
})
_SERVER_FIELDS = frozenset({
    "version", "role", "node_id", "enabled", "generation",
    "endpoint", "server_ca_sha256", "client_ca_sha256",
    "server_spki_sha256", "client_spki_sha256", "bearer_token_enabled",
    "interop_bin", "interop_sha256",
})
_WITNESS_FIELDS = frozenset({
    "version", "role", "node_id", "peer_id", "enabled", "generation",
    "history_id", "history_profile", "epoch", "trust_sha256", "policy_digest",
    "witness_key", "verifier_bin", "verifier_sha256",
})
_RELYING_FIELDS = frozenset({
    "version", "role", "node_id", "enabled", "generation",
    "topology_sha256", "peer_ids", "local_trust_sha256s",
    "interop_bin", "interop_sha256", "verifier_bin", "verifier_sha256",
})
_ROLE_FIELDS = {
    "producer": _PRODUCER_FIELDS,
    "server": _SERVER_FIELDS,
    "witness": _WITNESS_FIELDS,
    "relying": _RELYING_FIELDS,
}

_FORBIDDEN_NAMES = {
    "producer": frozenset({
        "root.key", "witness", "witness.key", "witness.db",
        "peer_store", "store", "store.key", "peer_store.db",
        "tls", "server.key", "server.pem", "client.key", "client.pem",
        "server-ca.pem", "client-ca.pem", "outbox", "bearer.token",
    }),
    "server": frozenset({
        "roles", "root.key", "issuer.key", "executor.key",
        "local_state.db", "trust.cbor", "witness", "witness.key", "witness.db",
        "peer_store", "store", "store.key", "peer_store.db",
        "handoff", "client.key", "client.pem",
    }),
    "witness": frozenset({
        "roles", "root.key", "issuer.key", "executor.key", "local_state.db",
        "peer_store", "store", "store.key", "peer_store.db",
        "tls", "server.key", "server.pem", "client.key", "client.pem",
        "server-ca.pem", "client-ca.pem", "outbox", "bearer.token",
    }),
    "relying": frozenset({
        "roles", "root.key", "issuer.key", "executor.key", "local_state.db",
        "witness", "witness.key", "witness.db",
        "server.key", "server.pem", "outbox",
    }),
}

_NODE_ID_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
_NODE_VER_RE = re.compile(r"v([0-9]+)\.[0-9]+\.[0-9]+")
_PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"
_PEM_END = b"-----END CERTIFICATE-----"
_FIXTURE_KEYS = frozenset((h.ROOT, h.ISSUER, h.EXECUTOR))


class OperatorError(ValueError):
    """Stable fail-closed error for Phase 48B local operator tooling."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


def require(condition: bool, code: str, detail: str = "") -> None:
    if not condition:
        raise OperatorError(code, detail)


def require_non_root() -> None:
    require(os.geteuid() != 0, "ERR_OP_ROOT_FORBIDDEN", "refusing to run as root (euid 0)")


def _check_node_id(value: Any, label: str = "node_id") -> str:
    require(type(value) is str and _NODE_ID_RE.fullmatch(value) is not None, "ERR_OP_CONFIG", f"invalid {label}")
    return value


def _check_hex64_nonzero(value: Any, label: str) -> str:
    require(contract.is_hex(value, 64) and value != "0" * 64, "ERR_OP_CONFIG", f"invalid or zero {label}")
    return value


def _check_reason(reason: str) -> str:
    require(
        type(reason) is str
        and 1 <= len(reason) <= MAX_REASON_LEN
        and all(0x20 <= ord(ch) < 0x7F for ch in reason),
        "ERR_OP_CONFIG",
        "reason must be 1..160 printable ASCII characters",
    )
    return reason


def _check_private_endpoint(endpoint: Any) -> tuple[str, int]:
    try:
        host: IPv4Address = topology._host(endpoint)
    except ValueError as exc:
        raise OperatorError("ERR_OP_ENDPOINT", str(exc)) from exc
    port = int(endpoint.rsplit(":", 1)[1])
    return str(host), port


def _base_epistemics() -> dict[str, Any]:
    return {
        **BLOCKED_STATUS,
        "local_execution_authorized": False,
        "operational_authority": False,
        "trust_policy_modified": False,
        "independence_proven": False,
        "physical_independence_proven": False,
        "admin_independence_proven": False,
        "execution_verified": False,
        "historical_execution_verified": False,
        "history_complete": False,
        "global_non_equivocation": False,
    }


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise OperatorError("ERR_OP_CONFIG", f"duplicate JSON field: {k}")
        out[k] = v
    return out


def _reject_float(_: str) -> Any:
    raise OperatorError("ERR_OP_CONFIG", "floats forbidden in operator JSON")


def _reject_const(_: str) -> Any:
    raise OperatorError("ERR_OP_CONFIG", "non-finite constants forbidden in operator JSON")


def parse_strict_json(raw: bytes, *, max_bytes: int, code: str = "ERR_OP_CONFIG") -> dict[str, Any]:
    require(type(raw) is bytes and 1 <= len(raw) <= max_bytes, code, "invalid JSON byte size")
    try:
        text = raw.decode("utf-8", errors="strict")
        doc = json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_float=_reject_float,
            parse_constant=_reject_const,
        )
    except OperatorError as exc:
        raise OperatorError(code, exc.detail) from exc
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise OperatorError(code, "invalid strict UTF-8 JSON") from exc
    require(type(doc) is dict, code, "JSON root must be an object")
    return doc


def encode_canonical_json(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")


def sync_directory(directory: Path) -> None:
    try:
        contract.sync_directory(directory)
    except contract.InterchangeError as exc:
        raise OperatorError("ERR_OP_IO", exc.detail) from exc


def check_private_dir(path: Path, code: str = "ERR_OP_UNSAFE_FILE") -> os.stat_result:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise OperatorError("ERR_OP_STATE_MISSING", f"missing directory: {path.name}") from exc
    except OSError as exc:
        raise OperatorError(code, f"cannot stat directory: {path.name}") from exc
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
        code,
        f"directory {path.name} must be non-symlink, owned by euid, and mode 0700",
    )
    return info


@contextmanager
def directory_lock(
    directory: Path,
    *,
    timeout: float = 10.0,
    shared: bool = False,
    deadline: float | None = None,
    timeout_code: str = "ERR_OP_BUSY",
):
    """All cooperating writers lock the stable directory, never a replaceable file."""
    if deadline is not None:
        require(time.monotonic() < deadline, timeout_code, "component lock deadline exceeded")
    info = check_private_dir(directory)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        until = deadline if deadline is not None else time.monotonic() + timeout
        while True:
            if deadline is not None:
                require(time.monotonic() < deadline, timeout_code, "component lock deadline exceeded")
            try:
                fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                left = until - time.monotonic()
                require(left > 0, timeout_code, "component lock unavailable")
                time.sleep(min(0.01, left))
        if deadline is not None:
            require(time.monotonic() < deadline, timeout_code, "component lock deadline exceeded")
        require(os.path.samestat(info, os.fstat(fd)) and os.path.samestat(info, check_private_dir(directory)),
                "ERR_OP_STATE_CORRUPT", "component directory changed")
        yield fd
    finally:
        os.close(fd)


def serialized(func):
    @wraps(func)
    def locked(*args, **kwargs):
        directory = args[0] if args else kwargs[func.__code__.co_varnames[0]]
        with directory_lock(directory):
            return func(*args, **kwargs)
    return locked


def read_checked_file(
    path: Path,
    limit: int,
    *,
    secret: bool = False,
    allowed_modes: frozenset[int] | None = None,
    code: str = "ERR_OP_UNSAFE_FILE",
) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise OperatorError("ERR_OP_STATE_MISSING", f"missing file: {path.name}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OperatorError(code, f"symlink forbidden: {path.name}") from exc
        raise OperatorError(code, f"cannot open file: {path.name}") from exc
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), code, f"expected regular file: {path.name}")
        require(info.st_nlink == 1, code, f"hard-linked file forbidden: {path.name}")
        require(info.st_size <= limit, code, f"file exceeds {limit} bytes: {path.name}")
        mode = stat.S_IMODE(info.st_mode)
        if secret:
            require(
                info.st_uid == os.geteuid() and mode == 0o600,
                code,
                f"secret file {path.name} must be owned by euid with mode 0600",
            )
        elif allowed_modes is not None:
            require(
                info.st_uid == os.geteuid() and mode in allowed_modes,
                code,
                f"file {path.name} must be owned by euid with mode in {sorted(oct(m) for m in allowed_modes)}",
            )
        else:
            require((mode & 0o022) == 0, code, f"writable public file forbidden: {path.name}")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        require(os.path.samestat(info, path.lstat()) and info.st_ctime_ns == after.st_ctime_ns
                and len(raw) == info.st_size, code, f"file changed while reading: {path.name}")
        return raw, info


def atomic_write_new_mode(path: Path, raw: bytes, mode: int = 0o600) -> None:
    require(not path.exists() and not path.is_symlink(), "ERR_OP_EXISTS", f"path already exists: {path.name}")
    parent = path.parent
    tmp = parent / f".{path.name}.tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        fd = os.open(tmp, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
            try:
                os.link(tmp, path)
            except FileExistsError as exc:
                raise OperatorError("ERR_OP_EXISTS", f"path already exists: {path.name}") from exc
        finally:
            tmp.unlink(missing_ok=True)
    except OperatorError:
        raise
    except OSError as exc:
        raise OperatorError("ERR_OP_IO", f"failed writing {path.name}") from exc
    sync_directory(parent)


def atomic_replace_private(path: Path, raw: bytes) -> None:
    parent = path.parent
    check_private_dir(parent)
    tmp = parent / f".{path.name}.tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        fd = os.open(tmp, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    except OperatorError:
        raise
    except OSError as exc:
        raise OperatorError("ERR_OP_IO", f"failed replacing {path.name}") from exc
    sync_directory(parent)


def _check_disjoint_paths(paths: list[Path], label: str) -> None:
    resolved = [p.absolute().resolve(strict=False) for p in paths]
    for i, a in enumerate(resolved):
        for b in resolved[i + 1 :]:
            require(
                a != b and a not in b.parents and b not in a.parents,
                "ERR_OP_SEPARATION",
                f"{label} directories must be distinct and non-overlapping",
            )


def _scan_forbidden(root: Path, role: str) -> None:
    forbidden = _FORBIDDEN_NAMES[role]
    stack = [root]
    seen = 0
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    seen += 1
                    require(seen <= 1024, "ERR_OP_UNSAFE_FILE", "directory entry bound exceeded")
                    name = entry.name
                    if entry.is_symlink():
                        raise OperatorError("ERR_OP_UNSAFE_FILE", f"symlink forbidden inside {role} directory: {name}")
                    if name in forbidden:
                        raise OperatorError("ERR_OP_SEPARATION", f"forbidden {role} entry present: {name}")
                    if entry.is_dir(follow_symlinks=False):
                        info = entry.stat(follow_symlinks=False)
                        require(
                            info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                            "ERR_OP_UNSAFE_FILE",
                            f"subdirectory {name} must be owned by euid with mode 0700",
                        )
                        stack.append(Path(entry.path))
        except OSError as exc:
            raise OperatorError("ERR_OP_UNSAFE_FILE", f"cannot inspect directory {current.name}") from exc


def _read_pipe_bounded(
    stream: Any, limit: int, out: list[bytes], flags: dict[str, bool], abort: Any, stop: threading.Event
) -> None:
    buf = bytearray()
    try:
        while not stop.is_set():
            if not select.select([stream], [], [], 0.05)[0]:
                continue
            chunk = stream.read(min(8192, limit + 1 - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > limit:
                flags["overflow"] = True
                abort()
                break
    except (OSError, ValueError):
        flags["io_error"] = True
        abort()
    finally:
        out.append(bytes(buf))


def run_scrubbed(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_s: float = MAX_SUBPROC_TIMEOUT_S,
) -> tuple[int, bytes, bytes]:
    deadline = time.monotonic() + timeout_s
    stop = threading.Event()
    readers: list[threading.Thread] = []
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_flags: dict[str, bool] = {}
    err_flags: dict[str, bool] = {}
    try:
        proc = subprocess.Popen(
            cmd,
            env=env,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
    except OSError as exc:
        raise OperatorError("ERR_OP_BINARY", "subprocess launch failed") from exc

    def abort() -> None:
        stop.set()
        try:
            proc.kill()
        except ProcessLookupError:
            pass

    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(cmd, timeout_s)
        return left

    try:
        for pipe, limit, chunks, flags in (
            (proc.stdout, MAX_STDOUT_BYTES, out_chunks, out_flags),
            (proc.stderr, MAX_STDERR_BYTES, err_chunks, err_flags),
        ):
            t = threading.Thread(target=_read_pipe_bounded, args=(pipe, limit, chunks, flags, abort, stop), daemon=True)
            readers.append(t)
            t.start()
        rc = proc.wait(timeout=remaining())
        for t in readers:
            t.join(timeout=remaining())
            if t.is_alive():
                raise subprocess.TimeoutExpired(cmd, timeout_s)
    except subprocess.TimeoutExpired as exc:
        raise OperatorError("ERR_OP_BINARY", "subprocess timed out") from exc
    finally:
        stop.set()
        try:
            if proc.poll() is None:
                abort()
                proc.wait(timeout=5)
        finally:
            for t in readers:
                if t.ident is not None:
                    t.join(timeout=1)
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()

    stdout = out_chunks[0] if out_chunks else b""
    stderr = err_chunks[0] if err_chunks else b""
    require(not out_flags.get("overflow") and len(stdout) <= MAX_STDOUT_BYTES, "ERR_OP_BINARY", "stdout exceeded bound")
    require(not err_flags.get("overflow") and len(stderr) <= MAX_STDERR_BYTES, "ERR_OP_BINARY", "stderr exceeded bound")
    require(not out_flags.get("io_error") and not err_flags.get("io_error"), "ERR_OP_BINARY", "pipe read error")
    return rc, stdout, stderr


def _run_json_ok(cmd: list[str], *, sdk_pin: str, cwd: Path, env: dict[str, str], err_code: str = "ERR_OP_SUBCOMMAND") -> dict[str, Any]:
    with executable_snapshot(cmd[0], sdk_pin, kind="interop") as (prefix, _):
        rc, stdout, stderr = run_scrubbed([*prefix, *cmd[1:]], cwd=cwd, env=env)
    if rc != 0:
        detail = err_code
        if stderr:
            try:
                err_doc = parse_strict_json(stderr, max_bytes=MAX_STDERR_BYTES, code=err_code)
                if type(err_doc.get("error")) is str:
                    detail = err_doc["error"]
            except OperatorError:
                token = stderr.decode("utf-8", errors="replace").strip().splitlines()[:1]
                if token:
                    detail = token[0].split(":", 1)[0][:64]
        raise OperatorError(err_code, f"command failed: {detail}")
    return parse_strict_json(stdout, max_bytes=MAX_STDOUT_BYTES, code="ERR_OP_SUBCOMMAND")


def _copy_sdk(launcher: Path, launcher_bytes: bytes, dest: Path, expected_record: str | None) -> str:
    record = _find_interop_record(launcher)
    require(record is not None, "ERR_OP_BINARY", "missing or ambiguous SDK RECORD")
    raw, _ = read_checked_file(record, 262144, code="ERR_OP_BINARY")
    digest = sha256_bytes(raw).hex()
    require(expected_record is None or digest == expected_record, "ERR_OP_BINARY_HASH", "SDK RECORD mismatch")
    inventory = {}
    launcher_ok = False
    site = record.parent.parent
    try:
        for name, encoded, size in csv.reader(io.StringIO(raw.decode("utf8")), strict=True):
            if name == "../../../bin/ailee-interop":
                require(not launcher_ok, "ERR_OP_BINARY", "duplicate launcher")
                launcher_ok = True
                body = launcher_bytes
            elif name.startswith("ailee_interop/"):
                path = Path(name)
                require(".." not in path.parts and str(path) == name, "ERR_OP_BINARY")
                if "__pycache__" in path.parts and name.endswith(".pyc"):
                    continue  # Never copied or executed.
                require(len(inventory) < 32 and name not in inventory, "ERR_OP_BINARY_HASH")
                body, _ = read_checked_file(site / path, 1024 * 1024, code="ERR_OP_BINARY")
                inventory[name] = sha256_bytes(body).hex()
                target = dest / path
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                target.write_bytes(body)
                target.chmod(0o400)
            else:
                continue
            expected = base64.urlsafe_b64encode(sha256_bytes(body)).decode().rstrip("=")
            require(encoded == "sha256=" + expected and size == str(len(body)), "ERR_OP_BINARY_HASH", "SDK file mismatch")
    except OperatorError:
        raise
    except (ValueError, csv.Error, OSError) as exc:
        raise OperatorError("ERR_OP_BINARY", "invalid installed SDK") from exc
    tree = "".join(f"{name} {inventory[name]}\n" for name in sorted(inventory))
    require(launcher_ok and sha256_bytes(tree.encode()).hex() == SDK_TREE,
            "ERR_OP_BINARY_HASH", "SDK contents differ from pinned release")
    root = site / "ailee_interop"
    actual = set()
    for file in root.rglob("*"):
        require(not file.is_symlink(), "ERR_OP_BINARY", "linked SDK file")
        if file.is_file() and not ("__pycache__" in file.parts and file.suffix == ".pyc"):
            actual.add(str(file.relative_to(site)))
    require(actual == set(inventory), "ERR_OP_BINARY_HASH", "extra or missing SDK files")
    return digest


@contextmanager
def executable_snapshot(path_str, expected_sha256, *, kind, expected_record=None):
    """Run only the bytes read from checked descriptors in private scratch.

    The operator Python interpreter and cryptography installation are trusted
    host prerequisites. Do not execute an installed script's shebang or pycs.
    """
    require(kind in ("interop", "verifier", "node"), "ERR_OP_BINARY")
    require(
        type(path_str) is str and 1 <= len(path_str) <= 4096
        and path_str.startswith("/") and path_str.isprintable()
        and Path(path_str).is_absolute() and ".." not in Path(path_str).parts,
        "ERR_OP_BINARY", "absolute binary path without '..' required",
    )
    _check_hex64_nonzero(expected_sha256, "binary pin")
    path = Path(path_str)
    try:
        raw, info = read_checked_file(path, 256 * 1024 * 1024, code="ERR_OP_BINARY")
        require(info.st_mode & 0o111 and os.access(path, os.X_OK), "ERR_OP_BINARY", "not executable")
        require(sha256_bytes(raw).hex() == expected_sha256, "ERR_OP_BINARY_HASH", "binary hash mismatch")
    except (OSError, OperatorError) as exc:
        if isinstance(exc, OperatorError) and exc.code == "ERR_OP_BINARY_HASH":
            raise
        raise OperatorError("ERR_OP_BINARY", "missing or unsafe executable") from exc
    with tempfile.TemporaryDirectory(prefix="ailee-bin-") as name:
        root = Path(name)
        target = root / kind
        target.write_bytes(raw)
        target.chmod(0o500)
        record = None
        prefix = [str(target)]
        if kind == "interop":
            record = _copy_sdk(path, raw, root, expected_record)
            # Only the verified tree is first on sys.path. -S avoids .pth files.
            import cryptography
            deps = Path(cryptography.__file__).resolve().parents[1]
            bootstrap = ("import sys,runpy;sys.path.insert(0,sys.argv[1]);sys.path.append(sys.argv[2]);"
                         "del sys.argv[:3];runpy.run_path(sys.argv[0],run_name='__main__')")
            prefix = [sys.executable, "-I", "-S", "-B", "-c", bootstrap, name, str(deps), str(target)]
        yield prefix, record


def check_pinned_binary(path_str: Any, expected_sha256: Any, *, kind: str, expected_record=None) -> dict[str, str]:
    env = {"PATH": ""} if kind == "verifier" else {"PATH": _MIN_SAFE_ENV_PATH}
    with executable_snapshot(path_str, expected_sha256, kind=kind, expected_record=expected_record) as (prefix, record):
        rc, stdout, _ = run_scrubbed([*prefix, "--version"], cwd=Path(prefix[-1]).parent, env=env, timeout_s=10.0)
    require(rc == 0, "ERR_OP_BINARY", f"{kind} --version failed")
    version_text = stdout.decode("utf-8", errors="strict").strip()
    if kind == "verifier":
        require(version_text == REQUIRED_VERIFIER_VERSION, "ERR_OP_BINARY_VERSION", f"expected {REQUIRED_VERIFIER_VERSION}")
    elif kind == "interop":
        require(version_text == REQUIRED_INTEROP_VERSION, "ERR_OP_BINARY_VERSION", f"expected {REQUIRED_INTEROP_VERSION}")
    else:
        match = _NODE_VER_RE.fullmatch(version_text)
        require(
            match is not None and int(match.group(1)) in SUPPORTED_NODE_MAJORS,
            "ERR_OP_BINARY_VERSION",
            f"unsupported node version: {version_text}",
        )
    return {"path": path_str, "sha256": expected_sha256, "version": version_text,
            **({"record_sha256": record} if record else {})}


def _find_interop_record(interop_bin: Path) -> Path | None:
    venv_root = interop_bin.parent.parent
    lib_dir = venv_root / "lib"
    if not lib_dir.is_dir():
        return None
    matches = sorted(lib_dir.glob("python*/site-packages/ailee_interop-1.1.0.dist-info/RECORD"))
    return matches[0] if len(matches) == 1 else None


def verify_artifacts(
    *,
    interop_bin: str | None = None,
    interop_sha256: str | None = None,
    interop_record_sha256: str | None = None,
    verifier_bin: str | None = None,
    verifier_sha256: str | None = None,
    node_bin: str | None = None,
    node_sha256: str | None = None,
) -> dict[str, Any]:
    require_non_root()
    checked: dict[str, Any] = {}
    if interop_bin is not None or interop_sha256 is not None:
        checked["interop"] = check_pinned_binary(interop_bin, interop_sha256, kind="interop",
                                                  expected_record=interop_record_sha256)
    else:
        require(interop_record_sha256 is None, "ERR_OP_CONFIG")
    if verifier_bin is not None or verifier_sha256 is not None:
        checked["verifier"] = check_pinned_binary(verifier_bin, verifier_sha256, kind="verifier")
    if node_bin is not None or node_sha256 is not None:
        checked["node"] = check_pinned_binary(node_bin, node_sha256, kind="node")
    require(bool(checked), "ERR_OP_CONFIG", "specify at least one artifact pair to verify")
    return {
        "artifacts": checked,
        "network_calls": 0,
        **_base_epistemics(),
    }


def _load_single_pem_cert(path: Path, expected_file_sha256: str | None = None) -> tuple[bytes, x509.Certificate, str, str]:
    raw, _ = read_checked_file(path, transport.MAX_CERT_BYTES, code="ERR_OP_TLS")
    require(
        raw.count(_PEM_BEGIN) == 1 and raw.count(_PEM_END) == 1,
        "ERR_OP_TLS",
        f"expected exactly one PEM certificate in {path.name}",
    )
    stripped = raw.strip()
    require(
        stripped.startswith(_PEM_BEGIN) and stripped.endswith(_PEM_END),
        "ERR_OP_TLS",
        f"unexpected trailing or leading data in {path.name}",
    )
    file_sha = sha256_bytes(raw).hex()
    if expected_file_sha256 is not None:
        _check_hex64_nonzero(expected_file_sha256, "ca_sha256")
        require(file_sha == expected_file_sha256, "ERR_OP_CA_PIN_MISMATCH", f"CA file SHA-256 mismatch: {path.name}")
    try:
        cert = x509.load_pem_x509_certificate(raw)
        spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception as exc:
        raise OperatorError("ERR_OP_TLS", f"invalid X.509 PEM certificate: {path.name}") from exc
    return raw, cert, file_sha, sha256_bytes(spki_der).hex()


def _load_private_key_spki(path: Path) -> tuple[bytes, str, bytes]:
    raw, _ = read_checked_file(path, transport.MAX_KEY_BYTES, secret=True, code="ERR_OP_TLS")
    try:
        priv = serialization.load_pem_private_key(raw, password=None)
        spki_der = priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception as exc:
        raise OperatorError("ERR_OP_TLS", f"invalid or encrypted TLS private key: {path.name}") from exc
    return raw, sha256_bytes(spki_der).hex(), spki_der


def _check_cert_validity(cert: x509.Certificate, label: str) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    require(
        cert.not_valid_before_utc <= now < cert.not_valid_after_utc,
        "ERR_OP_TLS",
        f"certificate outside validity window: {label}",
    )


def _validate_ca_cert(cert: x509.Certificate, label: str) -> None:
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    except x509.ExtensionNotFound as exc:
        raise OperatorError("ERR_OP_TLS", f"CA certificate missing BasicConstraints: {label}") from exc
    require(bc.ca is True, "ERR_OP_TLS", f"certificate is not a CA: {label}")
    _check_cert_validity(cert, label)


def _validate_leaf_cert(
    cert: x509.Certificate,
    ca_cert: x509.Certificate,
    *,
    expected_spki: str,
    actual_spki: str,
    role: str,
    expected_ip: str | None = None,
    key_spki: str | None = None,
) -> None:
    _check_hex64_nonzero(expected_spki, f"{role}_spki_sha256")
    require(actual_spki == expected_spki, "ERR_OP_SPKI_PIN_MISMATCH", f"{role} certificate SPKI mismatch")
    if key_spki is not None:
        require(key_spki == actual_spki, "ERR_OP_KEY_MISMATCH", f"{role} private key does not match certificate")
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        require(bc.ca is False, "ERR_OP_TLS", f"{role} leaf certificate must not be a CA")
    except x509.ExtensionNotFound:
        pass
    _check_cert_validity(cert, f"{role} leaf")
    try:
        cert.verify_directly_issued_by(ca_cert)
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise OperatorError("ERR_OP_TLS", f"{role} leaf certificate not issued by pinned CA") from exc
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        want = ExtendedKeyUsageOID.SERVER_AUTH if role == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
        require(want in eku, "ERR_OP_TLS", f"{role} certificate missing required EKU")
    except x509.ExtensionNotFound as exc:
        raise OperatorError("ERR_OP_TLS", "missing leaf EKU") from exc
    if role == "server":
        require(expected_ip is not None, "ERR_OP_CONFIG", "server IP required for SAN check")
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        except x509.ExtensionNotFound as exc:
            raise OperatorError("ERR_OP_TLS", "server certificate missing SubjectAlternativeName") from exc
        ips = san.get_values_for_type(x509.IPAddress)
        require(IPv4Address(expected_ip) in ips, "ERR_OP_TLS", "server certificate SAN missing endpoint IPv4")


def _validate_edge_tls(
    *,
    side: str,
    endpoint: str,
    server_ca_path: Path,
    client_ca_path: Path,
    server_ca_sha256: str,
    client_ca_sha256: str,
    server_spki_sha256: str,
    client_spki_sha256: str,
    leaf_cert_path: Path,
    leaf_key_path: Path,
) -> dict[str, Any]:
    host, port = _check_private_endpoint(endpoint)
    pins = (server_ca_sha256, client_ca_sha256, server_spki_sha256, client_spki_sha256)
    for name, val in zip(topology._TLS_PINS, pins):
        _check_hex64_nonzero(val, name)
    require(len(set(pins)) == 4, "ERR_OP_CREDENTIAL_REUSE", "edge CA and SPKI pins must all be distinct")

    srv_ca_raw, srv_ca_cert, _, srv_ca_spki = _load_single_pem_cert(server_ca_path, server_ca_sha256)
    cli_ca_raw, cli_ca_cert, _, cli_ca_spki = _load_single_pem_cert(client_ca_path, client_ca_sha256)
    _validate_ca_cert(srv_ca_cert, "server_ca")
    _validate_ca_cert(cli_ca_cert, "client_ca")
    require(srv_ca_spki != cli_ca_spki, "ERR_OP_CREDENTIAL_REUSE", "server CA and client CA share a key")

    leaf_raw, leaf_cert, _, leaf_spki = _load_single_pem_cert(leaf_cert_path)
    key_raw, key_spki, _ = _load_private_key_spki(leaf_key_path)
    if side == "server":
        _validate_leaf_cert(
            leaf_cert, srv_ca_cert,
            expected_spki=server_spki_sha256, actual_spki=leaf_spki,
            role="server", expected_ip=host, key_spki=key_spki,
        )
    else:
        _validate_leaf_cert(
            leaf_cert, cli_ca_cert,
            expected_spki=client_spki_sha256, actual_spki=leaf_spki,
            role="client", key_spki=key_spki,
        )
    require(leaf_spki not in (srv_ca_spki, cli_ca_spki), "ERR_OP_CREDENTIAL_REUSE", "leaf certificate reuses CA key")
    return {
        "host": host,
        "port": port,
        "server_ca_raw": srv_ca_raw,
        "client_ca_raw": cli_ca_raw,
        "leaf_raw": leaf_raw,
        "key_raw": key_raw,
        "leaf_spki_sha256": leaf_spki,
        "ca_spkis": (srv_ca_spki, cli_ca_spki),
    }


def _check_config_common(cfg: dict[str, Any], *, expected_role: str | None = None) -> str:
    require(cfg.get("version") == COMPONENT_VERSION, "ERR_OP_CONFIG", "unsupported component config version")
    role = cfg.get("role")
    require(type(role) is str and role in _ROLE_FIELDS, "ERR_OP_CONFIG", "invalid component role")
    if expected_role is not None:
        require(role == expected_role, "ERR_OP_CONFIG", f"expected role {expected_role}")
    require(cfg.keys() == _ROLE_FIELDS[role], "ERR_OP_CONFIG", "invalid component config fields")
    _check_node_id(cfg["node_id"])
    require(type(cfg["enabled"]) is bool, "ERR_OP_CONFIG", "enabled must be boolean")
    require(contract.is_strict_int(cfg["generation"], 1, MAX_GENERATION), "ERR_OP_CONFIG", "invalid generation")
    for field, value in cfg.items():
        if field.endswith(("_sha256", "_pub_hex")) or field in ("witness_key", "policy_digest"):
            _check_hex64_nonzero(value, field)
        elif field.endswith("_bin"):
            require(type(value) is str and value.startswith("/") and value.isprintable()
                    and ".." not in Path(value).parts, "ERR_OP_CONFIG", "invalid artifact path")
    if role in ("producer", "witness"):
        require(contract.is_hex(cfg["history_id"], 32) and contract.is_strict_int(cfg["epoch"], 1, 1)
                and cfg["history_profile"] in (contract.CATALOG_PROFILE, contract.SINGLE_PROFILE),
                "ERR_OP_CONFIG", "invalid history scope")
    if role == "witness":
        _check_node_id(cfg["peer_id"])
    if role == "server":
        _check_private_endpoint(cfg["endpoint"])
        require(type(cfg["bearer_token_enabled"]) is bool, "ERR_OP_CONFIG", "invalid bearer flag")
    if role == "relying":
        ids, pins = cfg["peer_ids"], cfg["local_trust_sha256s"]
        require(type(ids) is list and len(ids) == 2 and all(_check_node_id(i) for i in ids)
                and ids == sorted(set(ids)) and cfg["node_id"] not in ids
                and type(pins) is list and all(contract.is_hex(pin, 64) for pin in pins)
                and pins == sorted(set(pins)), "ERR_OP_CONFIG", "invalid local enrollment")
    return role


def load_component_config(directory: Path, *, expected_role: str | None = None) -> tuple[dict[str, Any], str]:
    require_non_root()
    check_private_dir(directory)
    raw, _ = read_checked_file(directory / "config.json", MAX_CONFIG_BYTES, secret=True, code="ERR_OP_CONFIG")
    cfg = parse_strict_json(raw, max_bytes=MAX_CONFIG_BYTES, code="ERR_OP_CONFIG")
    _check_config_common(cfg, expected_role=expected_role)
    return cfg, sha256_bytes(raw).hex()


def _load_trust_checked(path: Path, expected_sha256: str) -> tuple[bytes, h.Scope, bool, str, bytes]:
    raw, _ = read_checked_file(path, contract.MAX_TRUST_BYTES, allowed_modes=frozenset((0o400, 0o444, 0o600, 0o644)), code="ERR_OP_TRUST")
    try:
        scope, catalog_mode, history_profile, _, policy_digest = contract.load_v46_trust_bytes(raw, expected_sha256)
    except contract.InterchangeError as exc:
        raise OperatorError(exc.code, exc.detail) from exc
    return raw, scope, catalog_mode, history_profile, policy_digest


def init_producer(
    *,
    directory: Path,
    offline_root_dir: Path,
    node_id: str,
    history_id: str,
    runtime_profile: str,
    interop_bin: str,
    interop_sha256: str,
    verifier_bin: str,
    verifier_sha256: str,
    node_bin: str,
    node_sha256: str,
) -> dict[str, Any]:
    require_non_root()
    _check_node_id(node_id)
    require(contract.is_hex(history_id, 32), "ERR_OP_CONFIG", "history_id must be 32 lowercase hex")
    require(runtime_profile in ("catalog-v1", "single-add"), "ERR_OP_CONFIG", "unsupported runtime profile")
    _check_disjoint_paths([directory, offline_root_dir], "producer and offline root")
    require(not directory.exists() and not directory.is_symlink(), "ERR_OP_EXISTS", "producer directory already exists")
    require(not offline_root_dir.exists() and not offline_root_dir.is_symlink(), "ERR_OP_EXISTS", "offline root directory already exists")

    interop = check_pinned_binary(interop_bin, interop_sha256, kind="interop")
    verifier = check_pinned_binary(verifier_bin, verifier_sha256, kind="verifier")
    node = check_pinned_binary(node_bin, node_sha256, kind="node")

    # Run SDK 1.1.0 operator-provision into a private staging area, move root.key
    # into offline_root_dir, keep only issuer/executor/trust/journal in producer,
    # and discard the convenience witness/ and peer_store/ completely.
    node_path_dir = str(Path(node["path"]).parent)
    with tempfile.TemporaryDirectory(prefix="ailee-prov-") as tmp_name:
        stage = Path(tmp_name) / "op"
        meta = _run_json_ok(
            [
                interop["path"], "history", "operator-provision",
                "--directory", str(stage),
                "--history-id", history_id,
                "--profile", runtime_profile,
            ],
            sdk_pin=interop_sha256, cwd=Path(tmp_name),
            env={"PATH": node_path_dir},
        )
        trust_raw, _ = read_checked_file(stage / "roles/trust.cbor", contract.MAX_TRUST_BYTES, secret=True)
        root_raw, _ = read_checked_file(stage / "roles/root.key", 32, secret=True)
        issuer_raw, _ = read_checked_file(stage / "roles/issuer.key", 32, secret=True)
        executor_raw, _ = read_checked_file(stage / "roles/executor.key", 32, secret=True)
        db_raw, _ = read_checked_file(stage / "local_state.db", 1024 * 1024, secret=True)

        scope, _, history_profile, _, policy_digest = contract.load_v46_trust_bytes(trust_raw, meta["trust_sha256"])
        require(
            Ed25519PrivateKey.from_private_bytes(root_raw).public_key().public_bytes_raw() == scope.root
            and Ed25519PrivateKey.from_private_bytes(issuer_raw).public_key().public_bytes_raw() == scope.issuer
            and Ed25519PrivateKey.from_private_bytes(executor_raw).public_key().public_bytes_raw() == scope.executor,
            "ERR_OP_KEY_MISMATCH",
            "provisioned role keys do not match trust.cbor",
        )

        # Create offline root custody directory and live producer directory.
        # Clean up only newly created directories if setup fails partway.
        created: list[Path] = []
        try:
            offline_root_dir.mkdir(mode=0o700)
            created.append(offline_root_dir)
            atomic_write_new_mode(offline_root_dir / "root.key", root_raw, 0o600)
            atomic_write_new_mode(offline_root_dir / "trust.cbor", trust_raw, 0o600)
            custody = {
                "version": CUSTODY_VERSION,
                "node_id": node_id,
                "history_id": scope.history_id,
                "history_profile": history_profile,
                "trust_sha256": meta["trust_sha256"],
                "policy_digest": policy_digest.hex(),
                "root_pub_hex": scope.root.hex(),
                "offline_custody_note": "move_off_host_before_lab_qualification",
                "physical_airgap_proven": False,
                "independence_proven": False,
            }
            atomic_write_new_mode(offline_root_dir / "custody.json", encode_canonical_json(custody), 0o600)
            sync_directory(offline_root_dir.parent)

            # Live producer directory has NO root.key, NO witness/, NO peer_store/, NO outbox/.
            directory.mkdir(mode=0o700)
            created.append(directory)
            roles = directory / "roles"
            roles.mkdir(mode=0o700)
            atomic_write_new_mode(roles / "trust.cbor", trust_raw, 0o600)
            atomic_write_new_mode(roles / "issuer.key", issuer_raw, 0o600)
            atomic_write_new_mode(roles / "executor.key", executor_raw, 0o600)
            atomic_write_new_mode(directory / "local_state.db", db_raw, 0o600)
            state_dir = directory / "state"
            state_dir.mkdir(mode=0o700)

            cfg = {
                "version": COMPONENT_VERSION,
                "role": "producer",
                "node_id": node_id,
                "enabled": False,
                "generation": 1,
                "history_id": scope.history_id,
                "history_profile": history_profile,
                "epoch": contract.EXPECTED_EPOCH,
                "trust_sha256": meta["trust_sha256"],
                "policy_digest": policy_digest.hex(),
                "root_pub_hex": scope.root.hex(),
                "issuer_pub_hex": scope.issuer.hex(),
                "executor_pub_hex": scope.executor.hex(),
                "interop_bin": interop["path"],
                "interop_sha256": interop["sha256"],
                "verifier_bin": verifier["path"],
                "verifier_sha256": verifier["sha256"],
                "node_bin": node["path"],
                "node_sha256": node["sha256"],
            }
            cfg_raw = encode_canonical_json(cfg)
            atomic_write_new_mode(directory / "config.json", cfg_raw, 0o600)
            sync_directory(directory)
            sync_directory(directory.parent)
        except BaseException:
            for d in reversed(created):
                shutil.rmtree(d, ignore_errors=True)
            raise

    return {
        "role": "producer",
        "node_id": node_id,
        "enabled": False,
        "generation": 1,
        "history_id": scope.history_id,
        "history_profile": history_profile,
        "epoch": contract.EXPECTED_EPOCH,
        "trust_sha256": meta["trust_sha256"],
        "policy_digest": policy_digest.hex(),
        "root_pub_hex": scope.root.hex(),
        "issuer_pub_hex": scope.issuer.hex(),
        "executor_pub_hex": scope.executor.hex(),
        "root_key_removed_from_producer": not (directory / "roles/root.key").exists(),
        "convenience_witness_discarded": True,
        "config_sha256": sha256_bytes(cfg_raw).hex(),
        **_base_epistemics(),
    }


def init_server(
    *,
    directory: Path,
    node_id: str,
    endpoint: str,
    server_ca: Path,
    client_ca: Path,
    server_cert: Path,
    server_key: Path,
    server_ca_sha256: str,
    client_ca_sha256: str,
    server_spki_sha256: str,
    client_spki_sha256: str,
    interop_bin: str,
    interop_sha256: str,
    bearer_token_file: Path | None = None,
) -> dict[str, Any]:
    require_non_root()
    _check_node_id(node_id)
    require(not directory.exists() and not directory.is_symlink(), "ERR_OP_EXISTS", "server directory already exists")
    interop = check_pinned_binary(interop_bin, interop_sha256, kind="interop")
    checked = _validate_edge_tls(
        side="server",
        endpoint=endpoint,
        server_ca_path=server_ca,
        client_ca_path=client_ca,
        server_ca_sha256=server_ca_sha256,
        client_ca_sha256=client_ca_sha256,
        server_spki_sha256=server_spki_sha256,
        client_spki_sha256=client_spki_sha256,
        leaf_cert_path=server_cert,
        leaf_key_path=server_key,
    )
    bearer_raw: bytes | None = None
    if bearer_token_file is not None:
        try:
            transport.load_bearer_token(bearer_token_file)
        except contract.InterchangeError as exc:
            raise OperatorError("ERR_OP_TLS", exc.detail) from exc
        bearer_raw, _ = read_checked_file(bearer_token_file, transport.MAX_BEARER_BYTES, secret=True, code="ERR_OP_TLS")

    directory.mkdir(mode=0o700)
    try:
        (directory / "outbox").mkdir(mode=0o700)
        (directory / "run").mkdir(mode=0o700)
        atomic_write_new_mode(directory / "run/managed", b"ailee-local-lease/1\n")
        tls_dir = directory / "tls"
        tls_dir.mkdir(mode=0o700)
        atomic_write_new_mode(tls_dir / "server-ca.pem", checked["server_ca_raw"], 0o600)
        atomic_write_new_mode(tls_dir / "client-ca.pem", checked["client_ca_raw"], 0o600)
        atomic_write_new_mode(tls_dir / "server.pem", checked["leaf_raw"], 0o600)
        atomic_write_new_mode(tls_dir / "server.key", checked["key_raw"], 0o600)
        if bearer_raw is not None:
            atomic_write_new_mode(tls_dir / "bearer.token", bearer_raw, 0o600)

        cfg = {
            "version": COMPONENT_VERSION,
            "role": "server",
            "node_id": node_id,
            "enabled": False,
            "generation": 1,
            "endpoint": endpoint,
            "server_ca_sha256": server_ca_sha256,
            "client_ca_sha256": client_ca_sha256,
            "server_spki_sha256": server_spki_sha256,
            "client_spki_sha256": client_spki_sha256,
            "bearer_token_enabled": bearer_raw is not None,
            "interop_bin": interop["path"],
            "interop_sha256": interop["sha256"],
        }
        cfg_raw = encode_canonical_json(cfg)
        atomic_write_new_mode(directory / "config.json", cfg_raw, 0o600)
        sync_directory(directory)
        sync_directory(directory.parent)
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return {
        "role": "server",
        "node_id": node_id,
        "enabled": False,
        "generation": 1,
        "endpoint": endpoint,
        "outbox_only": True,
        "server_spki_sha256": server_spki_sha256,
        "client_spki_sha256": client_spki_sha256,
        "config_sha256": sha256_bytes(cfg_raw).hex(),
        **_base_epistemics(),
    }


def init_witness(
    *,
    directory: Path,
    node_id: str,
    peer_id: str,
    trust_path: Path,
    trust_sha256: str,
    verifier_bin: str,
    verifier_sha256: str,
) -> dict[str, Any]:
    require_non_root()
    _check_node_id(node_id)
    _check_node_id(peer_id, "peer_id")
    require(node_id != peer_id, "ERR_OP_CONFIG", "witness node_id and peer_id must differ")
    require(not directory.exists() and not directory.is_symlink(), "ERR_OP_EXISTS", "witness directory already exists")
    verifier = check_pinned_binary(verifier_bin, verifier_sha256, kind="verifier")
    trust_raw, scope, _, history_profile, policy_digest = _load_trust_checked(trust_path, trust_sha256)

    directory.mkdir(mode=0o700)
    try:
        atomic_write_new_mode(directory / "trust.cbor", trust_raw, 0o600)
        signer_dir = directory / "signer"
        try:
            res = witness.execute(
                _WitnessInitArgs(command="init", directory=signer_dir, trust=directory / "trust.cbor", trust_sha256=trust_sha256)
            )
        except h.PilotError as exc:
            raise OperatorError(str(exc), "witness initialization failed") from exc
        witness_key = res["witness_key"]
        witness.check_key(scope, bytes.fromhex(witness_key))

        cfg = {
            "version": COMPONENT_VERSION,
            "role": "witness",
            "node_id": node_id,
            "peer_id": peer_id,
            "enabled": False,
            "generation": 1,
            "history_id": scope.history_id,
            "history_profile": history_profile,
            "epoch": contract.EXPECTED_EPOCH,
            "trust_sha256": trust_sha256,
            "policy_digest": policy_digest.hex(),
            "witness_key": witness_key,
            "verifier_bin": verifier["path"],
            "verifier_sha256": verifier["sha256"],
        }
        cfg_raw = encode_canonical_json(cfg)
        atomic_write_new_mode(directory / "config.json", cfg_raw, 0o600)
        sync_directory(directory)
        sync_directory(directory.parent)
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return {
        "role": "witness",
        "node_id": node_id,
        "peer_id": peer_id,
        "enabled": False,
        "generation": 1,
        "history_id": scope.history_id,
        "trust_sha256": trust_sha256,
        "policy_digest": policy_digest.hex(),
        "witness_key": witness_key,
        "remote_signing_endpoint": False,
        "config_sha256": sha256_bytes(cfg_raw).hex(),
        **_base_epistemics(),
    }


class _WitnessInitArgs:
    def __init__(self, *, command: str, directory: Path, trust: Path, trust_sha256: str) -> None:
        self.command = command
        self.directory = directory
        self.trust = trust
        self.trust_sha256 = trust_sha256


def _parse_and_validate_topology_file(
    topology_raw: bytes,
    trust_files: dict[str, bytes],
    witness_keys: dict[str, str],
) -> dict[str, Any]:
    try:
        topology.validate_topology(topology_raw, trust_files=trust_files, witness_keys=witness_keys)
    except ValueError as exc:
        raise OperatorError("ERR_OP_TOPOLOGY", str(exc)) from exc
    return parse_strict_json(topology_raw, max_bytes=topology.MAX_BYTES, code="ERR_OP_TOPOLOGY")


def _expected_local_policy_sha(peer: dict[str, Any]) -> str:
    return contract.local_policy_sha256(
        trust_sha256=peer["trust_sha256"],
        history_id=peer["history_id"],
        policy_digest=bytes.fromhex(peer["policy_digest"]),
        witness_key_hex=peer["witness_key"],
        trusted_mainnet_tip=None,
        minimum_confirmations=None,
        require_witness=True,
        require_bitcoin=False,
    ).hex()


def init_relying(
    *,
    directory: Path,
    topology_path: Path,
    trust_paths: dict[str, Path],
    witness_keys: dict[str, str],
    tls_inputs: dict[str, dict[str, Path]],
    interop_bin: str,
    interop_sha256: str,
    verifier_bin: str,
    verifier_sha256: str,
    local_trusts: list[tuple[Path, str]] | None = None,
) -> dict[str, Any]:
    require_non_root()
    require(not directory.exists() and not directory.is_symlink(), "ERR_OP_EXISTS", "relying directory already exists")
    interop = check_pinned_binary(interop_bin, interop_sha256, kind="interop")
    verifier = check_pinned_binary(verifier_bin, verifier_sha256, kind="verifier")

    topo_raw, _ = read_checked_file(topology_path, topology.MAX_BYTES, allowed_modes=frozenset((0o400, 0o444, 0o600, 0o644)), code="ERR_OP_TOPOLOGY")
    topo_doc = parse_strict_json(topo_raw, max_bytes=topology.MAX_BYTES, code="ERR_OP_TOPOLOGY")
    peers = topo_doc.get("peers")
    require(type(peers) is list and len(peers) == 2, "ERR_OP_TOPOLOGY", "expected two peers in topology")
    peer_ids = [p.get("peer_id") for p in peers if type(p) is dict]
    require(
        len(peer_ids) == 2 and all(type(pid) is str for pid in peer_ids)
        and set(trust_paths.keys()) == set(peer_ids)
        and set(witness_keys.keys()) == set(peer_ids)
        and set(tls_inputs.keys()) == set(peer_ids),
        "ERR_OP_CONFIG",
        "supply trust, witness key, and TLS files for the exact two topology peers",
    )
    trust_files: dict[str, bytes] = {}
    for pid in peer_ids:
        raw, _ = read_checked_file(trust_paths[pid], contract.MAX_TRUST_BYTES, allowed_modes=frozenset((0o400, 0o444, 0o600, 0o644)), code="ERR_OP_TRUST")
        trust_files[pid] = raw
    topo_doc = _parse_and_validate_topology_file(topo_raw, trust_files, witness_keys)

    # Validate TLS files and private key uniqueness for both edges BEFORE creating state.
    edge_checked: dict[str, dict[str, Any]] = {}
    edge_bearer: dict[str, bytes | None] = {}
    ca_spkis_seen: set[str] = set()
    leaf_spkis_seen: set[str] = set()
    for peer in topo_doc["peers"]:
        pid = peer["peer_id"]
        files = tls_inputs[pid]
        require(
            {"server_ca", "client_ca", "client_cert", "client_key"}.issubset(files.keys()),
            "ERR_OP_CONFIG",
            f"missing TLS input files for peer {pid}",
        )
        checked = _validate_edge_tls(
            side="client",
            endpoint=peer["endpoint"],
            server_ca_path=files["server_ca"],
            client_ca_path=files["client_ca"],
            server_ca_sha256=peer["server_ca_sha256"],
            client_ca_sha256=peer["client_ca_sha256"],
            server_spki_sha256=peer["server_spki_sha256"],
            client_spki_sha256=peer["client_spki_sha256"],
            leaf_cert_path=files["client_cert"],
            leaf_key_path=files["client_key"],
        )
        for spki in checked["ca_spkis"]:
            require(spki not in ca_spkis_seen, "ERR_OP_CREDENTIAL_REUSE", "reused CA key across edges")
            ca_spkis_seen.add(spki)
        require(checked["leaf_spki_sha256"] not in leaf_spkis_seen, "ERR_OP_CREDENTIAL_REUSE", "reused client key across edges")
        leaf_spkis_seen.add(checked["leaf_spki_sha256"])
        bearer_raw: bytes | None = None
        if "bearer_token_file" in files and files["bearer_token_file"] is not None:
            try:
                transport.load_bearer_token(files["bearer_token_file"])
            except contract.InterchangeError as exc:
                raise OperatorError("ERR_OP_TLS", exc.detail) from exc
            bearer_raw, _ = read_checked_file(files["bearer_token_file"], transport.MAX_BEARER_BYTES, secret=True, code="ERR_OP_TLS")
        edge_checked[pid] = checked
        edge_bearer[pid] = bearer_raw

    loaded_locals: list[tuple[str, bytes]] = []
    for l_path, l_pin in local_trusts or []:
        l_raw, _, _, _, _ = _load_trust_checked(l_path, l_pin)
        loaded_locals.append((l_pin, l_raw))

    directory.mkdir(mode=0o700)
    try:
        atomic_write_new_mode(directory / "topology.json", topo_raw, 0o600)
        trust_dir = directory / "trust"
        trust_dir.mkdir(mode=0o700)
        tls_root = directory / "tls"
        tls_root.mkdir(mode=0o700)
        if loaded_locals:
            (directory / "local_trust").mkdir(mode=0o700)

        store_dir = directory / "store"
        safe_env = {"PATH": _MIN_SAFE_ENV_PATH}
        _run_json_ok([interop["path"], "history", "init-recipient", "--directory", str(store_dir)], sdk_pin=interop_sha256, cwd=directory, env=safe_env)

        local_pins_sorted: list[str] = []
        for l_pin, l_raw in sorted(loaded_locals, key=lambda x: x[0]):
            if l_pin in local_pins_sorted:
                continue
            l_dest = directory / "local_trust" / f"{l_pin}.cbor"
            atomic_write_new_mode(l_dest, l_raw, 0o600)
            _run_json_ok(
                [interop["path"], "history", "register-local", "--directory", str(store_dir), "--trust", str(l_dest), "--trust-sha256", l_pin],
                sdk_pin=interop_sha256, cwd=directory,
                env=safe_env,
            )
            local_pins_sorted.append(l_pin)

        pinned_summary: dict[str, dict[str, Any]] = {}
        for peer in topo_doc["peers"]:
            pid = peer["peer_id"]
            t_dest = trust_dir / f"{pid}.cbor"
            atomic_write_new_mode(t_dest, trust_files[pid], 0o600)
            pin_res = _run_json_ok(
                [
                    interop["path"], "history", "pin-peer",
                    "--directory", str(store_dir),
                    "--trust", str(t_dest),
                    "--trust-sha256", peer["trust_sha256"],
                    "--peer-label", pid,
                    "--witness-key", peer["witness_key"],
                    "--require-witness",
                ],
                sdk_pin=interop_sha256, cwd=directory,
                env=safe_env,
            )
            require(
                pin_res.get("local_policy_sha256") == _expected_local_policy_sha(peer),
                "ERR_OP_PIN_MISMATCH",
                f"unexpected local_policy_sha256 for peer {pid}",
            )
            p_tls = tls_root / pid
            p_tls.mkdir(mode=0o700)
            checked = edge_checked[pid]
            atomic_write_new_mode(p_tls / "server-ca.pem", checked["server_ca_raw"], 0o600)
            atomic_write_new_mode(p_tls / "client-ca.pem", checked["client_ca_raw"], 0o600)
            atomic_write_new_mode(p_tls / "client.pem", checked["leaf_raw"], 0o600)
            atomic_write_new_mode(p_tls / "client.key", checked["key_raw"], 0o600)
            if edge_bearer[pid] is not None:
                atomic_write_new_mode(p_tls / "bearer.token", edge_bearer[pid], 0o600)  # type: ignore[arg-type]
            pinned_summary[pid] = {
                "history_id": peer["history_id"],
                "trust_sha256": peer["trust_sha256"],
                "policy_digest": peer["policy_digest"],
                "local_policy_sha256": pin_res["local_policy_sha256"],
                "witness_key": peer["witness_key"],
                "require_witness": True,
            }

        cfg = {
            "version": COMPONENT_VERSION,
            "role": "relying",
            "node_id": topo_doc["recipient_id"],
            "enabled": False,
            "generation": 1,
            "topology_sha256": sha256_bytes(topo_raw).hex(),
            "peer_ids": sorted(peer_ids),
            "local_trust_sha256s": local_pins_sorted,
            "interop_bin": interop["path"],
            "interop_sha256": interop["sha256"],
            "verifier_bin": verifier["path"],
            "verifier_sha256": verifier["sha256"],
        }
        cfg_raw = encode_canonical_json(cfg)
        atomic_write_new_mode(directory / "config.json", cfg_raw, 0o600)
        sync_directory(directory)
        sync_directory(directory.parent)
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return {
        "role": "relying",
        "node_id": topo_doc["recipient_id"],
        "enabled": False,
        "generation": 1,
        "topology_sha256": cfg["topology_sha256"],
        "peers": pinned_summary,
        "scheduler_installed": False,
        "listener": False,
        "config_sha256": sha256_bytes(cfg_raw).hex(),
        **_base_epistemics(),
    }


def check_lease_directory(directory: Path) -> None:
    check_private_dir(directory / "run")
    marker, _ = read_checked_file(directory / "run/managed", 64, secret=True, code="ERR_OP_IDENTITY")
    require(marker == b"ailee-local-lease/1\n", "ERR_OP_IDENTITY", "unmanaged server directory")


def _sqlite_info(path: Path, max_bytes: int) -> os.stat_result:
    # Closing an unrelated descriptor here releases the process's POSIX locks.
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise OperatorError("ERR_OP_STATE_MISSING", "missing database") from exc
    except OSError as exc:
        raise OperatorError("ERR_OP_UNSAFE_FILE", "database stat failed") from exc
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= max_bytes,
            "ERR_OP_UNSAFE_FILE", "unsafe database")
    require(info.st_size >= 4096, "ERR_OP_STATE_CORRUPT", "truncated database")
    return info


def _same_database(path, info, limit):
    require(os.path.samestat(info, _sqlite_info(path, limit)), "ERR_OP_STATE_CORRUPT", "database replaced")


def _check_sqlite_file(path: Path, *, max_bytes: int) -> os.stat_result:
    info = _sqlite_info(path, max_bytes)
    try:
        db = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, isolation_level=None, timeout=3)
        try:
            _same_database(path, info, max_bytes)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            require(db.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)], "ERR_OP_STATE_CORRUPT")
            require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "ERR_OP_STATE_CORRUPT")
            _same_database(path, info, max_bytes)
        finally:
            db.close()
    except sqlite3.Error as exc:
        raise OperatorError("ERR_OP_STATE_CORRUPT", "database integrity check failed") from exc
    return info


@contextmanager
def journal_transaction(path: Path):
    limit = 1024 * 1024
    info = _check_sqlite_file(path, max_bytes=limit)
    with producer._transaction(path) as db:
        _same_database(path, info, limit)
        yield db
        _same_database(path, info, limit)
    _same_database(path, info, limit)


def validate_component(
    directory: Path,
    *,
    expected_role: str | None = None,
    check_binaries: bool = True,
) -> dict[str, Any]:
    """Validate one component directory offline with zero network calls or writes."""
    cfg, cfg_sha = load_component_config(directory, expected_role=expected_role)
    role = cfg["role"]
    _scan_forbidden(directory, role)
    extra: dict[str, Any] = {}

    if role == "producer":
        if check_binaries:
            check_pinned_binary(cfg["interop_bin"], cfg["interop_sha256"], kind="interop")
            check_pinned_binary(cfg["verifier_bin"], cfg["verifier_sha256"], kind="verifier")
            check_pinned_binary(cfg["node_bin"], cfg["node_sha256"], kind="node")
        require(contract.is_hex(cfg["history_id"], 32), "ERR_OP_CONFIG", "invalid history_id")
        require(contract.is_strict_int(cfg["epoch"], contract.EXPECTED_EPOCH, contract.EXPECTED_EPOCH), "ERR_OP_CONFIG", "invalid epoch")
        roles_dir = directory / "roles"
        check_private_dir(roles_dir)
        require(not (roles_dir / "root.key").exists() and not (roles_dir / "root.key").is_symlink(), "ERR_OP_SEPARATION", "root.key must be offline")
        _, scope, catalog_mode, history_profile, policy_digest = _load_trust_checked(roles_dir / "trust.cbor", cfg["trust_sha256"])
        require(
            scope.history_id == cfg["history_id"]
            and history_profile == cfg["history_profile"]
            and policy_digest.hex() == cfg["policy_digest"]
            and scope.root.hex() == cfg["root_pub_hex"]
            and scope.issuer.hex() == cfg["issuer_pub_hex"]
            and scope.executor.hex() == cfg["executor_pub_hex"],
            "ERR_OP_TRUST",
            "producer config disagrees with trust.cbor",
        )
        issuer_raw, _ = read_checked_file(roles_dir / "issuer.key", 32, secret=True)
        exec_raw, _ = read_checked_file(roles_dir / "executor.key", 32, secret=True)
        require(len(issuer_raw) == 32 and len(exec_raw) == 32, "ERR_OP_KEY_MISMATCH", "role key must be 32 bytes")
        require(
            Ed25519PrivateKey.from_private_bytes(issuer_raw).public_key().public_bytes_raw() == scope.issuer
            and Ed25519PrivateKey.from_private_bytes(exec_raw).public_key().public_bytes_raw() == scope.executor,
            "ERR_OP_KEY_MISMATCH",
            "producer role key does not match trust.cbor",
        )
        db_path = directory / "local_state.db"
        # Validate sealed journal contents match this exact trust scope.
        try:
            with journal_transaction(db_path) as db:
                if catalog_mode:
                    from pilots.runtime_execution import journal

                    _, history, pending = journal._load(db, scope.history_id, scope)
                else:
                    _, history, pending = producer._load(db, scope.history_id, scope)
        except (h.PilotError, sqlite3.Error, ValueError) as exc:
            raise OperatorError("ERR_OP_STATE_CORRUPT", "producer journal validation failed") from exc
        check_private_dir(directory / "state")
        extra = {
            "history_id": scope.history_id,
            "history_profile": history_profile,
            "trust_sha256": cfg["trust_sha256"],
            "local_event_count": len(history["events"]),
            "unresolved_hold": pending is not None,
            "root_key_present_online": False,
        }

    elif role == "server":
        if check_binaries:
            check_pinned_binary(cfg["interop_bin"], cfg["interop_sha256"], kind="interop")
        require(type(cfg["bearer_token_enabled"]) is bool, "ERR_OP_CONFIG", "invalid bearer_token_enabled")
        outbox = directory / "outbox"
        tls_dir = directory / "tls"
        check_private_dir(outbox)
        check_private_dir(tls_dir)
        check_lease_directory(directory)
        for pem_name in ("server-ca.pem", "client-ca.pem", "server.pem"):
            read_checked_file(tls_dir / pem_name, transport.MAX_CERT_BYTES, secret=True, code="ERR_OP_UNSAFE_FILE")
        checked = _validate_edge_tls(
            side="server",
            endpoint=cfg["endpoint"],
            server_ca_path=tls_dir / "server-ca.pem",
            client_ca_path=tls_dir / "client-ca.pem",
            server_ca_sha256=cfg["server_ca_sha256"],
            client_ca_sha256=cfg["client_ca_sha256"],
            server_spki_sha256=cfg["server_spki_sha256"],
            client_spki_sha256=cfg["client_spki_sha256"],
            leaf_cert_path=tls_dir / "server.pem",
            leaf_key_path=tls_dir / "server.key",
        )
        bearer_path = tls_dir / "bearer.token"
        if cfg["bearer_token_enabled"]:
            try:
                transport.load_bearer_token(bearer_path)
            except contract.InterchangeError as exc:
                raise OperatorError("ERR_OP_TLS", exc.detail) from exc
        else:
            require(not bearer_path.exists() and not bearer_path.is_symlink(), "ERR_OP_CONFIG", "unexpected bearer.token present")
        try:
            entries = transport._list_outbox_entries(outbox)
        except contract.InterchangeError as exc:
            raise OperatorError(exc.code, exc.detail) from exc
        extra = {
            "endpoint": cfg["endpoint"],
            "bind_host": checked["host"],
            "bind_port": checked["port"],
            "outbox_packages": len(entries),
            "outbox_only": True,
            "client_spki_allowlist_count": 1,
        }

    elif role == "witness":
        _check_node_id(cfg["peer_id"], "peer_id")
        require(cfg["node_id"] != cfg["peer_id"], "ERR_OP_CONFIG", "witness node_id and peer_id must differ")
        if check_binaries:
            check_pinned_binary(cfg["verifier_bin"], cfg["verifier_sha256"], kind="verifier")
        _check_hex64_nonzero(cfg["witness_key"], "witness_key")
        _, scope, catalog_mode, history_profile, policy_digest = _load_trust_checked(directory / "trust.cbor", cfg["trust_sha256"])
        require(
            scope.history_id == cfg["history_id"]
            and history_profile == cfg["history_profile"]
            and contract.is_strict_int(cfg["epoch"], contract.EXPECTED_EPOCH, contract.EXPECTED_EPOCH)
            and policy_digest.hex() == cfg["policy_digest"],
            "ERR_OP_TRUST",
            "witness config disagrees with trust.cbor",
        )
        w_pub = bytes.fromhex(cfg["witness_key"])
        try:
            witness.check_key(scope, w_pub)
        except h.PilotError as exc:
            raise OperatorError("ERR_OP_ROLE_OVERLAP", str(exc)) from exc
        signer_dir = directory / "signer"
        check_private_dir(signer_dir)
        w_key_raw, _ = read_checked_file(signer_dir / "witness.key", 32, secret=True)
        require(len(w_key_raw) == 32, "ERR_OP_KEY_MISMATCH", "witness key must be 32 bytes")
        require(
            Ed25519PrivateKey.from_private_bytes(w_key_raw).public_key().public_bytes_raw() == w_pub,
            "ERR_OP_KEY_MISMATCH",
            "witness.key does not match configured witness_key",
        )
        w_db = signer_dir / "witness.db"
        # Verify signed witness checkpoint integrity directly.
        try:
            with journal_transaction(w_db) as db:
                stored = producer._snapshot(db)
            saved = h.canonical(stored)
            h.fields(saved, "checkpoint", "signature")
            prior = saved["checkpoint"]
            h.fields(prior, "version", "history_id", "policy_digest", "count", "head")
            h.verify(w_pub, "witness", prior, saved["signature"])
            count = prior["count"]
            require(type(count) is int and 0 <= count <= h.MAX_EVENTS, "ERR_OP_STATE_CORRUPT", "invalid witness count")
            require(
                contract.is_bstr32(prior["head"]) and (count > 0 or prior["head"] == h.GENESIS)
                and prior == witness.checkpoint(scope, count, prior["head"], catalog=catalog_mode),
                "ERR_OP_STATE_CORRUPT",
                "witness checkpoint scope mismatch",
            )
        except (h.PilotError, sqlite3.Error, ValueError) as exc:
            raise OperatorError("ERR_OP_STATE_CORRUPT", "witness database validation failed") from exc
        extra = {
            "peer_id": cfg["peer_id"],
            "history_id": scope.history_id,
            "witness_key": cfg["witness_key"],
            "signed_count": count,
            "signed_head": prior["head"].hex(),
            "remote_signing_endpoint": False,
        }

    elif role == "relying":
        if check_binaries:
            check_pinned_binary(cfg["interop_bin"], cfg["interop_sha256"], kind="interop")
            check_pinned_binary(cfg["verifier_bin"], cfg["verifier_sha256"], kind="verifier")
        _check_hex64_nonzero(cfg["topology_sha256"], "topology_sha256")
        require(
            type(cfg["peer_ids"]) is list and len(cfg["peer_ids"]) == 2
            and cfg["peer_ids"] == sorted(set(cfg["peer_ids"])),
            "ERR_OP_CONFIG",
            "invalid peer_ids",
        )
        require(
            type(cfg["local_trust_sha256s"]) is list
            and cfg["local_trust_sha256s"] == sorted(set(cfg["local_trust_sha256s"]))
            and all(contract.is_hex(x, 64) for x in cfg["local_trust_sha256s"]),
            "ERR_OP_CONFIG",
            "invalid local_trust_sha256s",
        )
        topo_raw, _ = read_checked_file(directory / "topology.json", topology.MAX_BYTES, secret=True, code="ERR_OP_TOPOLOGY")
        require(sha256_bytes(topo_raw).hex() == cfg["topology_sha256"], "ERR_OP_TOPOLOGY", "topology.json SHA-256 mismatch")
        topo_doc = parse_strict_json(topo_raw, max_bytes=topology.MAX_BYTES, code="ERR_OP_TOPOLOGY")
        peers = topo_doc.get("peers")
        require(type(peers) is list and len(peers) == 2, "ERR_OP_TOPOLOGY", "expected two peers")
        require(topo_doc.get("recipient_id") == cfg["node_id"], "ERR_OP_TOPOLOGY", "recipient_id mismatch")
        topo_ids = sorted(p["peer_id"] for p in peers if type(p) is dict and type(p.get("peer_id")) is str)
        require(topo_ids == cfg["peer_ids"], "ERR_OP_TOPOLOGY", "peer_ids disagree with topology.json")

        trust_dir = directory / "trust"
        tls_root = directory / "tls"
        store_dir = directory / "store"
        check_private_dir(trust_dir)
        check_private_dir(tls_root)
        check_private_dir(store_dir)
        trust_files: dict[str, bytes] = {}
        witness_keys: dict[str, str] = {}
        for peer in peers:
            pid = peer["peer_id"]
            raw, _ = read_checked_file(trust_dir / f"{pid}.cbor", contract.MAX_TRUST_BYTES, secret=True, code="ERR_OP_TRUST")
            trust_files[pid] = raw
            witness_keys[pid] = peer.get("witness_key")
        topo_doc = _parse_and_validate_topology_file(topo_raw, trust_files, witness_keys)

        # Verify store.key does not overlap peer/witness keys or fixture keys.
        seal_raw, _ = read_checked_file(store_dir / "store.key", 32, secret=True)
        require(len(seal_raw) == 32, "ERR_OP_STATE_CORRUPT", "store.key must be 32 bytes")
        seal_pub = Ed25519PrivateKey.from_private_bytes(seal_raw).public_key().public_bytes_raw()
        require(seal_pub not in _FIXTURE_KEYS, "ERR_OP_ROLE_OVERLAP", "store.key overlaps fixture key")
        store_info = _check_sqlite_file(store_dir / "peer_store.db", max_bytes=contract.MAX_PEER_STORE_BYTES)

        # Verify per-edge TLS files and local inspect against installed SDK 1.1.0.
        if cfg["local_trust_sha256s"]:
            local_dir = directory / "local_trust"
            check_private_dir(local_dir)
            for l_pin in cfg["local_trust_sha256s"]:
                l_raw, _ = read_checked_file(local_dir / f"{l_pin}.cbor", contract.MAX_TRUST_BYTES, secret=True, code="ERR_OP_TRUST")
                try:
                    contract.load_v46_trust_bytes(l_raw, l_pin)
                except contract.InterchangeError as exc:
                    raise OperatorError(exc.code, exc.detail) from exc
        ca_spkis_seen: set[str] = set()
        leaf_spkis_seen: set[str] = set()
        peer_status: dict[str, dict[str, Any]] = {}
        safe_env = {"PATH": _MIN_SAFE_ENV_PATH}
        for peer in topo_doc["peers"]:
            pid = peer["peer_id"]
            p_tls = tls_root / pid
            check_private_dir(p_tls)
            for pem_name in ("server-ca.pem", "client-ca.pem", "client.pem"):
                read_checked_file(p_tls / pem_name, transport.MAX_CERT_BYTES, secret=True, code="ERR_OP_UNSAFE_FILE")
            bearer_path = p_tls / "bearer.token"
            if bearer_path.exists() or bearer_path.is_symlink():
                try:
                    transport.load_bearer_token(bearer_path)
                except contract.InterchangeError as exc:
                    raise OperatorError("ERR_OP_TLS", exc.detail) from exc
            checked = _validate_edge_tls(
                side="client",
                endpoint=peer["endpoint"],
                server_ca_path=p_tls / "server-ca.pem",
                client_ca_path=p_tls / "client-ca.pem",
                server_ca_sha256=peer["server_ca_sha256"],
                client_ca_sha256=peer["client_ca_sha256"],
                server_spki_sha256=peer["server_spki_sha256"],
                client_spki_sha256=peer["client_spki_sha256"],
                leaf_cert_path=p_tls / "client.pem",
                leaf_key_path=p_tls / "client.key",
            )
            for spki in checked["ca_spkis"]:
                require(spki not in ca_spkis_seen, "ERR_OP_CREDENTIAL_REUSE", "reused CA key across edges")
                ca_spkis_seen.add(spki)
            require(checked["leaf_spki_sha256"] not in leaf_spkis_seen, "ERR_OP_CREDENTIAL_REUSE", "reused client key across edges")
            leaf_spkis_seen.add(checked["leaf_spki_sha256"])
            insp = _run_json_ok(
                [
                    cfg["interop_bin"], "history", "inspect",
                    "--directory", str(store_dir),
                    "--peer-trust-sha256", peer["trust_sha256"],
                    "--history-id", peer["history_id"],
                ],
                sdk_pin=cfg["interop_sha256"], cwd=directory,
                env=safe_env,
                err_code="ERR_OP_STORE_INVALID",
            )
            require(
                insp.get("local_policy_sha256") == _expected_local_policy_sha(peer),
                "ERR_OP_PIN_MISMATCH",
                f"stored policy differs from topology for peer {pid}",
            )
            require(insp.get("local_execution_authorized") is False, "ERR_OP_AUTHORITY", "unexpected authority flag")
            _same_database(store_dir / "peer_store.db", store_info, contract.MAX_PEER_STORE_BYTES)
            peer_status[pid] = {
                "history_id": peer["history_id"],
                "row_version": insp["row_version"],
                "retained_count": insp["retained_count"],
                "retained_head": insp["retained_head"],
                "local_policy_sha256": insp["local_policy_sha256"],
            }
        extra = {
            "topology_sha256": cfg["topology_sha256"],
            "peers": peer_status,
            "scheduler_installed": False,
            "listener": False,
        }

    return {
        "valid": True,
        "role": role,
        "node_id": cfg["node_id"],
        "enabled": cfg["enabled"],
        "generation": cfg["generation"],
        "config_sha256": cfg_sha,
        "network_calls": 0,
        **extra,
        **_base_epistemics(),
    }


@serialized
def set_enabled(
    directory: Path,
    *,
    enabled: bool,
    expected_generation: int,
    reason: str,
    expected_config_sha256: str | None = None,
) -> dict[str, Any]:
    """Explicitly flip enabled/disabled with a higher local generation (no external fence)."""
    require_non_root()
    require(type(enabled) is bool, "ERR_OP_CONFIG", "enabled must be boolean")
    require(contract.is_strict_int(expected_generation, 1, MAX_GENERATION - 1), "ERR_OP_CONFIG", "invalid or exhausted generation")
    _check_reason(reason)
    cfg, digest = load_component_config(directory)
    require(expected_config_sha256 is None or expected_config_sha256 == digest, "ERR_OP_CONFIG_CHANGED")
    require(not enabled or expected_generation < MAX_GENERATION - 1, "ERR_OP_CONFIG", "reserve final disable")
    require(cfg["generation"] == expected_generation, "ERR_OP_GENERATION_MISMATCH", "expected_generation does not match current config")

    if cfg["role"] == "server":
        from pilots.network.lifecycle import is_server_running

        require(not is_server_running(directory), "ERR_OP_RUNNING", "stop server before disabling")

    if enabled:
        require(validate_component(directory)["config_sha256"] == digest, "ERR_OP_CONFIG_CHANGED")
    require(load_component_config(directory)[1] == digest, "ERR_OP_CONFIG_CHANGED")
    updated = {**cfg, "enabled": enabled, "generation": expected_generation + 1}
    raw = encode_canonical_json(updated)
    atomic_replace_private(directory / "config.json", raw)
    require(load_component_config(directory)[1] == sha256_bytes(raw).hex(), "ERR_OP_CONFIG_CHANGED")
    return {
        "role": updated["role"],
        "node_id": updated["node_id"],
        "enabled": updated["enabled"],
        "previous_generation": expected_generation,
        "generation": updated["generation"],
        "reason": reason,
        "config_sha256": sha256_bytes(raw).hex(),
        "note": "local_config_generation_only_not_external_fence",
        **_base_epistemics(),
    }


def validate_lab(
    *,
    producer_a: Path,
    server_a: Path,
    producer_b: Path,
    server_b: Path,
    witness_a: Path,
    witness_b: Path,
    relying: Path,
    offline_root_a: Path | None = None,
    offline_root_b: Path | None = None,
    check_binaries: bool = True,
) -> dict[str, Any]:
    """Cross-check all seven online components (plus optional offline roots) offline."""
    require_non_root()
    all_dirs = [producer_a, server_a, producer_b, server_b, witness_a, witness_b, relying]
    if offline_root_a is not None:
        all_dirs.append(offline_root_a)
    if offline_root_b is not None:
        all_dirs.append(offline_root_b)
    _check_disjoint_paths(all_dirs, "component and custody")

    pa = validate_component(producer_a, expected_role="producer", check_binaries=check_binaries)
    sa = validate_component(server_a, expected_role="server", check_binaries=check_binaries)
    pb = validate_component(producer_b, expected_role="producer", check_binaries=check_binaries)
    sb = validate_component(server_b, expected_role="server", check_binaries=check_binaries)
    wa = validate_component(witness_a, expected_role="witness", check_binaries=check_binaries)
    wb = validate_component(witness_b, expected_role="witness", check_binaries=check_binaries)
    rel = validate_component(relying, expected_role="relying", check_binaries=check_binaries)

    pa_cfg, _ = load_component_config(producer_a, expected_role="producer")
    sa_cfg, _ = load_component_config(server_a, expected_role="server")
    pb_cfg, _ = load_component_config(producer_b, expected_role="producer")
    sb_cfg, _ = load_component_config(server_b, expected_role="server")
    wa_cfg, _ = load_component_config(witness_a, expected_role="witness")
    wb_cfg, _ = load_component_config(witness_b, expected_role="witness")
    rel_cfg, _ = load_component_config(relying, expected_role="relying")

    # Cross-check node IDs and topology binding.
    topo_raw, _ = read_checked_file(relying / "topology.json", topology.MAX_BYTES, secret=True, code="ERR_OP_TOPOLOGY")
    topo_doc = parse_strict_json(topo_raw, max_bytes=topology.MAX_BYTES, code="ERR_OP_TOPOLOGY")
    by_peer = {p["peer_id"]: p for p in topo_doc["peers"]}

    for label, p_cfg, s_cfg, w_cfg in (
        ("a", pa_cfg, sa_cfg, wa_cfg),
        ("b", pb_cfg, sb_cfg, wb_cfg),
    ):
        pid = p_cfg["node_id"]
        require(pid in by_peer, "ERR_OP_TOPOLOGY", f"producer {label} node_id missing from topology")
        peer = by_peer[pid]
        require(s_cfg["node_id"] == pid, "ERR_OP_TOPOLOGY", f"server {label} node_id mismatch")
        require(w_cfg["peer_id"] == pid, "ERR_OP_TOPOLOGY", f"witness {label} peer_id mismatch")
        for field in ("history_id", "history_profile", "epoch", "trust_sha256", "policy_digest"):
            require(
                p_cfg[field] == peer[field] and w_cfg[field] == peer[field],
                "ERR_OP_PIN_MISMATCH",
                f"component {label} disagrees on {field}",
            )
        require(w_cfg["witness_key"] == peer["witness_key"], "ERR_OP_PIN_MISMATCH", f"witness {label} key mismatch")
        for field in ("endpoint", "server_ca_sha256", "client_ca_sha256", "server_spki_sha256", "client_spki_sha256"):
            require(s_cfg[field] == peer[field], "ERR_OP_TLS", f"server {label} disagrees with topology on {field}")

    # Disjointness across all evidence keys + store seal key + TLS keys.
    ev_keys: set[bytes] = set()
    for group in (
        (pa_cfg["root_pub_hex"], pa_cfg["issuer_pub_hex"], pa_cfg["executor_pub_hex"], wa_cfg["witness_key"]),
        (pb_cfg["root_pub_hex"], pb_cfg["issuer_pub_hex"], pb_cfg["executor_pub_hex"], wb_cfg["witness_key"]),
    ):
        for khex in group:
            raw_k = bytes.fromhex(khex)
            require(raw_k not in ev_keys and raw_k not in _FIXTURE_KEYS, "ERR_OP_CREDENTIAL_REUSE", "reused evidence key")
            ev_keys.add(raw_k)
    seal_raw, _ = read_checked_file(relying / "store/store.key", 32, secret=True)
    seal_pub = Ed25519PrivateKey.from_private_bytes(seal_raw).public_key().public_bytes_raw()
    require(seal_pub not in ev_keys and seal_pub not in _FIXTURE_KEYS, "ERR_OP_CREDENTIAL_REUSE", "store key overlaps evidence key")

    # Distinct TLS pins & private keys across both edges.
    all_tls_pins: list[str] = []
    tls_key_spkis: set[str] = set()
    for s_cfg, s_dir in ((sa_cfg, server_a), (sb_cfg, server_b)):
        all_tls_pins.extend(s_cfg[f] for f in topology._TLS_PINS)
        _, k_spki, _ = _load_private_key_spki(s_dir / "tls/server.key")
        require(k_spki not in tls_key_spkis, "ERR_OP_CREDENTIAL_REUSE", "reused server TLS private key")
        tls_key_spkis.add(k_spki)
    for pid in rel_cfg["peer_ids"]:
        _, k_spki, _ = _load_private_key_spki(relying / "tls" / pid / "client.key")
        require(k_spki not in tls_key_spkis, "ERR_OP_CREDENTIAL_REUSE", "reused client TLS private key")
        tls_key_spkis.add(k_spki)
    require(len(set(all_tls_pins)) == 8, "ERR_OP_CREDENTIAL_REUSE", "all eight per-edge TLS pins must be distinct")

    # Optional offline root custody directory audit.
    if offline_root_a is not None or offline_root_b is not None:
        root_pubs: set[bytes] = set()
        for opt_dir, p_cfg in ((offline_root_a, pa_cfg), (offline_root_b, pb_cfg)):
            if opt_dir is None:
                continue
            check_private_dir(opt_dir)
            r_raw, _ = read_checked_file(opt_dir / "root.key", 32, secret=True)
            require(len(r_raw) == 32, "ERR_OP_KEY_MISMATCH", "offline root.key must be 32 bytes")
            r_pub = Ed25519PrivateKey.from_private_bytes(r_raw).public_key().public_bytes_raw()
            require(r_pub.hex() == p_cfg["root_pub_hex"], "ERR_OP_KEY_MISMATCH", "offline root.key does not match producer trust")
            require(r_pub not in root_pubs, "ERR_OP_CREDENTIAL_REUSE", "shared offline root key")
            root_pubs.add(r_pub)

    return {
        "valid": True,
        "scope": "local_lab_files_only_not_independent_hosts",
        "components": {
            "producer_a": {"node_id": pa["node_id"], "enabled": pa["enabled"], "generation": pa["generation"]},
            "server_a": {"node_id": sa["node_id"], "enabled": sa["enabled"], "generation": sa["generation"]},
            "producer_b": {"node_id": pb["node_id"], "enabled": pb["enabled"], "generation": pb["generation"]},
            "server_b": {"node_id": sb["node_id"], "enabled": sb["enabled"], "generation": sb["generation"]},
            "witness_a": {"node_id": wa["node_id"], "enabled": wa["enabled"], "generation": wa["generation"]},
            "witness_b": {"node_id": wb["node_id"], "enabled": wb["enabled"], "generation": wb["generation"]},
            "relying": {"node_id": rel["node_id"], "enabled": rel["enabled"], "generation": rel["generation"]},
        },
        "distinct_tls_pins": 8,
        "distinct_evidence_and_seal_keys": len(ev_keys) + 1,
        "network_calls": 0,
        **_base_epistemics(),
    }
