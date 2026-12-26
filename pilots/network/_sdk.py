"""Standard-library-only bootstrap for the operator CLI, before SDK imports."""

import hashlib
import importlib.util
import os
import stat
import sys
import tempfile
from pathlib import Path

# SHA-256 of sorted "<path> <file SHA-256>\n" lines for 1.1.0 at 5bb81fa.
SDK_TREE = "d0171345bc5da0b9c9948be6d5f9db5ddc519ac96e956598a16f2f4d8e20c753"


def isolated_sdk():
    """Keep the returned private tree alive for the full CLI invocation."""
    spec = importlib.util.find_spec("ailee_interop")
    if spec is None or not spec.origin or "ailee_interop" in sys.modules:
        raise ValueError("missing or preloaded SDK")
    root = Path(spec.origin).parent
    tmp = tempfile.TemporaryDirectory(prefix="ailee-import-")
    records = []
    try:
        for file in root.rglob("*"):
            if file.is_symlink():
                raise ValueError("linked SDK member")
            if file.is_dir() or ("__pycache__" in file.parts and file.suffix == ".pyc"):
                continue
            if len(records) >= 32:
                raise ValueError("extra SDK member")
            with os.fdopen(os.open(file, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > 1048576:
                    raise ValueError("invalid SDK member")
                raw = stream.read(1048577)
            name = file.relative_to(root.parent)
            records.append(f"{name} {hashlib.sha256(raw).hexdigest()}\n")
            copy = Path(tmp.name) / name
            copy.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            copy.write_bytes(raw)
            copy.chmod(0o400)
        if hashlib.sha256("".join(sorted(records)).encode()).hexdigest() != SDK_TREE:
            raise ValueError("SDK content mismatch")
        sys.path.insert(0, tmp.name)
        return tmp
    except BaseException:
        tmp.cleanup()
        raise
