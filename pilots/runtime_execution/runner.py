"""Uncommitted experiment: raw output only, never a receipt or proof."""
import os
from pathlib import Path
import re
import shutil
import subprocess
from .profile import TIMEOUT_MS, select

def run_uncommitted(artifact: bytes, data: bytes, allowed: frozenset[bytes]) -> tuple[str, bytes]:
    select(artifact, allowed, data)
    node = shutil.which("node")
    if node is None:
        raise ValueError("ENGINE_UNAVAILABLE")
    try:
        with subprocess.Popen(
            [node, "--no-addons", str(Path(__file__).with_name("worker.cjs")), artifact.hex(), data.hex()],
            env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
        ) as child:
            try:
                status = child.wait(timeout=TIMEOUT_MS / 1000)
            except BaseException:
                child.kill()
                raise
            if status != 0:
                raise ValueError("WORKER_FAILED")
            os.set_blocking(child.stdout.fileno(), False)
            response = child.stdout.read(15)
            if response is None or not 10 <= len(response) <= 14 or child.stdout.read(1) != b"":
                raise ValueError("INVALID_WORKER_RESPONSE")
            version = response[4:].decode("ascii")
            if re.fullmatch(r"(20|22|24|26)\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})", version) is None:
                raise ValueError("INVALID_WORKER_RESPONSE")
            return version, response[:4]
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise ValueError("WORKER_FAILED") from exc
