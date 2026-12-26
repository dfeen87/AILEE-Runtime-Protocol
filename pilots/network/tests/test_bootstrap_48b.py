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


@pytest.mark.parametrize("change", ["marker", "directory"])
def test_supervision_cancels_on_control_loss(tmp_path, change):
    from hashlib import sha256

    component = tmp_path / "component"
    run = component / "run"
    component.mkdir(mode=0o700)
    run.mkdir(mode=0o700)
    for path, body in [(component / "config.json", b"{}"), (run / "server.pid.json", b"{}"),
                       (run / "managed", b"ailee-local-lease/1\n")]:
        c.atomic_write_new_mode(path, body)
    script = tmp_path / "live.py"
    script.write_text("import time\ntime.sleep(10)\n")
    guard = Path(lifecycle.__file__).with_name("_serve.py")
    digest = sha256(b"{}").hexdigest()
    with c.directory_lock(run) as lease:
        with subprocess.Popen([sys.executable, "-I", "-S", "-B", str(guard), str(lease),
                               digest, "nonce", str(tmp_path), str(tmp_path), str(script)],
                              cwd=component, pass_fds=(lease,), stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
            try:
                p.stdin.write(digest.encode())
                p.stdin.flush()
                assert json.loads(p.stdout.readline()) == dict(managed="nonce", pid=p.pid)
                if change == "marker":
                    (run / "managed").unlink()
                else:
                    component.rename(tmp_path / "moved")
                assert p.wait(timeout=1) == 0
            finally:
                if p.poll() is None:
                    p.kill()
