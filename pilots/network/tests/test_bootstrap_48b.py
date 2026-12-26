"""Offline startup controls. No listener is opened."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from pilots.network import components as c, lifecycle


def test_cli_refuses_changed_sdk_before_import(tmp_path):
    import ailee_interop

    tree = tmp_path / "ailee_interop"
    shutil.copytree(Path(ailee_interop.__file__).parent, tree)
    with (tree / "__init__.py").open("a") as f:
        f.write("\n# simulated drift\n")
    result = subprocess.run([sys.executable, "-B", "-m", "pilots.network", "--help"],
                            capture_output=True, env={**os.environ, "PYTHONPATH": str(tmp_path)}, timeout=5)
    assert result.returncode == 1 and json.loads(result.stderr)["error"] == "ERR_OP_BINARY_HASH"


def test_missing_lease_cannot_confirm_old_server_stopped(tmp_path):
    (tmp_path / "run").mkdir(mode=0o700)
    with pytest.raises(c.OperatorError):
        lifecycle.is_server_running(tmp_path)


def test_control_eof_cancels_unpublished_start(tmp_path):
    script = tmp_path / "startup.py"
    script.write_text("import time\nprint('ready', flush=True)\ntime.sleep(10)\n")
    guard = Path(lifecycle.__file__).with_name("_serve.py")
    with c.directory_lock(tmp_path) as lease:
        with subprocess.Popen([sys.executable, "-I", "-S", "-B", str(guard), str(lease),
                               "x", "y", str(tmp_path), str(tmp_path), str(script)],
                              cwd=tmp_path, pass_fds=(lease,), stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
            try:
                assert p.stdout.readline() == b"ready\n"
                p.stdin.close()
                assert p.wait(timeout=3) == 0
            finally:
                if p.poll() is None:
                    p.kill()
