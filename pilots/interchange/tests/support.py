"""Shared helpers for Phase 47A/47B interchange tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

VERIFY = Path(
    os.environ.get(
        "AILEE_VERIFY_BIN",
        Path(__file__).resolve().parents[3] / "sdk/ailee-verify/target/debug/ailee-verify",
    )
).resolve()


def assert_no_generic_verified(obj: Any) -> None:
    if isinstance(obj, dict):
        assert "verified" not in obj, f"unexpected generic 'verified' field in {obj.keys()}"
        for value in obj.values():
            assert_no_generic_verified(value)
    elif isinstance(obj, list):
        for item in obj:
            assert_no_generic_verified(item)


def run_interchange(*args: str, error: str | None = None, env: dict[str, str] | None = None) -> dict[str, Any] | None:
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.interchange", *args],
        capture_output=True,
        timeout=20,
        check=False,
        env=env,
    )
    if error is not None:
        assert proc.returncode == 1, f"expected failure {error}, got rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"
        assert not proc.stdout, proc.stdout
        payload = json.loads(proc.stderr.decode("utf-8"))
        assert payload["error"] == error, payload
        assert payload["local_execution_authorized"] is False
        return None
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert not proc.stderr, proc.stderr
    result = json.loads(proc.stdout.decode("utf-8"))
    assert_no_generic_verified(result)
    return result
