"""Use freshly generated synthetic keys. Never persist them in a fixture."""

import json
import os
import subprocess
import sys
from pathlib import Path

from pilots.execution_history import operator, producer

SDK = Path(__file__).resolve().parents[3] / "sdk/ailee-verify"
VERIFY = Path(os.environ.get("AILEE_VERIFY_BIN", SDK / "target/debug/ailee-verify")).resolve()
FIXTURE = SDK / "tests/fixtures/execution-history-v1/two-events.cbor"
HISTORY = "0123456789abcdef0123456789abcdef"
DATA = bytes.fromhex("1100000019000000")
NONCE = "1" * 32


def cli(program, *args, error=None, env=None):
    result = subprocess.run(
        [sys.executable, "-B", "-m", "pilots.execution_history." + program, *args],
        capture_output=True,
        timeout=10,
        check=False,
        env=env,
    )
    if error:
        assert result.returncode == 1 and not result.stdout
        assert json.loads(result.stderr)["error"] == error
        return
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def verify(bundle, trust, pin, *args, expected=HISTORY, error=None):
    result = subprocess.run(
        [
            VERIFY,
            "verify-operator-history",
            "--bundle",
            bundle,
            "--history-id",
            expected,
            "--trust",
            trust,
            "--trust-sha256",
            pin,
            *args,
        ],
        env={"PATH": ""},
        cwd=bundle.parent,
        capture_output=True,
        timeout=10,
        check=False,
    )
    if error:
        assert result.returncode != 0 and not result.stdout, result.stdout
        assert error.encode() in result.stderr, result.stderr
        return
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


class LocalOperator:
    def __init__(self, folder, history_id=HISTORY):
        self.folder = folder
        self.keys = folder / "roles"
        self.trust = self.keys / "trust.cbor"
        self.pin = operator.provision(self.keys, history_id)["trust_sha256"]
        self.scope, self.signature = operator.load_trust(self.trust, self.pin)
        self.executor = producer.Executor(
            self.scope, operator.load_key(self.keys / "executor.key", self.scope.executor)
        )
        self.state = self.new_store("state.db")

    def new_store(self, name):
        path = self.folder / name
        producer.initialize_store(path, self.scope.history_id, self.executor, self.signature)
        return path

    def append(self, name, nonce=NONCE, data=DATA, state=None):
        grant = operator.issue(self.scope, self.keys / "issuer.key", nonce, data)
        result = producer.dispatch(state or self.state, self.scope.history_id, grant, self.executor)
        path = self.folder / name
        operator.write_new(path, result)
        return path

    def verify(self, path, *args, **kwargs):
        return verify(path, self.trust, self.pin, *args, **kwargs)

    def retain(self, path, *args):
        destination = path.with_suffix(".checkpoint")
        report = self.verify(path, *args, "--checkpoint-out", destination)
        return report, ["--previous", destination, "--previous-digest", report["checkpoint_digest"]]
