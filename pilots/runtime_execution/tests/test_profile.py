import hashlib
import os
import struct
import subprocess
from pathlib import Path
import pytest
from pilots.runtime_execution import profile, runner

def test_catalog_is_exact():
    assert len(profile.CATALOG) == 2
    for module in (profile.ADD, profile.MUL):
        assert len(module.artifact) == 41
        assert hashlib.sha256(module.artifact).digest() == module.digest
        assert module.abi == "i32le,i32le->i32le"
        assert profile.select(module.artifact, frozenset({module.digest}), bytes(8)) == module

def test_selection_fails_closed():
    with pytest.raises(ValueError, match="UNAUTHORIZED_MODULE"):
        profile.select(profile.MUL.artifact, frozenset({profile.ADD.digest}), bytes(8))
    for allowed in (frozenset(), frozenset({bytes(32)}), {profile.ADD.digest}):
        with pytest.raises(ValueError, match="INVALID_ALLOWLIST"):
            profile.select(profile.ADD.artifact, allowed, bytes(8))
    for data in (b"", bytes(7), bytes(9), bytearray(8)):
        with pytest.raises(ValueError, match="INVALID_INPUT"):
            profile.select(profile.ADD.artifact, frozenset({profile.ADD.digest}), data)
    for module in (profile.ADD, profile.MUL):
        for index in range(len(module.artifact)):
            altered = bytearray(module.artifact)
            altered[index] ^= 1
            with pytest.raises(ValueError, match="UNSUPPORTED_MODULE"):
                profile.select(bytes(altered), frozenset(profile.CATALOG), bytes(8))

@pytest.mark.parametrize("module", [profile.ADD, profile.MUL])
@pytest.mark.parametrize("a,b", [(0,0), (7,-3), (2147483647,1), (-2147483648,-1), (65536,65536)])
def test_node_wasm_result(module, a, b):
    version, output = runner.run_uncommitted(module.artifact, struct.pack("<ii", a, b), frozenset({module.digest}))
    expected = a + b if module is profile.ADD else a * b
    assert output == struct.pack("<I", expected & 0xffffffff)
    assert version

def test_worker_independently_rejects_unknown():
    node = runner.shutil.which("node")
    assert node is not None
    worker = Path(runner.__file__).with_name("worker.cjs")
    altered = profile.ADD.artifact[:-2] + b"\x6b\x0b"
    result = subprocess.run([node, "--no-addons", str(worker), altered.hex(), bytes(8).hex()], capture_output=True)
    assert result.returncode != 0 and result.stdout == b""

def test_unclosed_worker_pipe_fails(monkeypatch):
    class OpenPipe:
        def __init__(self, *args, **kwargs):
            read_fd, self.write_fd = os.pipe()
            os.write(self.write_fd, b"000024.3.0")
            self.stdout = os.fdopen(read_fd, "rb", buffering=0)
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.stdout.close()
            os.close(self.write_fd)
        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(runner.shutil, "which", lambda _: "/fake/node")
    monkeypatch.setattr(runner.subprocess, "Popen", OpenPipe)
    with pytest.raises(ValueError, match="INVALID_WORKER_RESPONSE"):
        runner.run_uncommitted(profile.ADD.artifact, bytes(8), frozenset({profile.ADD.digest}))

def test_no_spawn_for_unauthorized(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("spawned")
    monkeypatch.setattr(runner.subprocess, "Popen", forbidden)
    with pytest.raises(ValueError, match="UNAUTHORIZED_MODULE"):
        runner.run_uncommitted(profile.MUL.artifact, bytes(8), frozenset({profile.ADD.digest}))

def test_timeout_kills_child(monkeypatch):
    killed = []
    class TimedOut:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def wait(self, timeout=None):
            assert timeout == 3
            raise subprocess.TimeoutExpired("worker", timeout)
        def kill(self): killed.append(True)
    monkeypatch.setattr(runner.shutil, "which", lambda _: "/fake/node")
    monkeypatch.setattr(runner.subprocess, "Popen", TimedOut)
    with pytest.raises(ValueError, match="WORKER_FAILED"):
        runner.run_uncommitted(profile.ADD.artifact, bytes(8), frozenset({profile.ADD.digest}))
    assert killed == [True]
