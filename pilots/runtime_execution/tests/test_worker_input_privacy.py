"""Regression for the process-list exposure of runtime inputs."""
import subprocess
from pilots.execution_history import producer
from pilots.runtime_execution import auth_profile, journal

def test_worker_input_is_not_in_argv(monkeypatch):
    real_popen = subprocess.Popen
    seen = []
    secret_input = bytes.fromhex("1337a55a12345678")
    def checked_popen(argv, **kwargs):
        assert secret_input.hex() not in " ".join(argv)
        assert len(argv) == 4
        assert kwargs["stdin"] == subprocess.PIPE
        assert kwargs["env"] == {}
        seen.append(argv[2])
        return real_popen(argv, **kwargs)
    monkeypatch.setattr(producer.subprocess, "Popen", checked_popen)
    producer._execute(producer.ARTIFACT, secret_input)
    for module in auth_profile.MODULES:
        journal._execute(module.digest, secret_input)
    assert len(seen) == 3

def test_catalog_worker_rejects_short_and_extra_input():
    from pathlib import Path
    import shutil

    node = shutil.which("node")
    assert node is not None
    worker = Path(journal.__file__).with_name("catalog_worker.cjs")
    for module in auth_profile.MODULES:
        for payload in (b"", bytes(7), bytes(9)):
            result = subprocess.run(
                [node, "--no-addons", worker, module.artifact.hex()],
                input=payload, env={}, capture_output=True, timeout=5, check=False,
            )
            assert result.returncode != 0 and result.stdout == b""

def test_short_or_broken_stdin_fails_closed(monkeypatch):
    import pytest

    for broken in (False, True):
        class Sink:
            def write(self, data):
                if broken:
                    raise BrokenPipeError()
                return len(data) - 1

        class Child:
            stdin = Sink()
            killed = False
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def kill(self):
                self.killed = True

        child = Child()
        monkeypatch.setattr(producer.subprocess, "Popen", lambda *a, **kw: child)
        with pytest.raises(producer.PilotError, match="WORKER_FAILED"):
            producer._execute(producer.ARTIFACT, bytes(8))
        assert child.killed
