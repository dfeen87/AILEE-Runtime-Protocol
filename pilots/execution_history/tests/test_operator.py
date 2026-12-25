"""Use freshly generated synthetic keys. Never persist them in a fixture."""

import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import operator, producer, profile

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


@pytest.fixture
def local():
    with TemporaryDirectory() as directory:
        yield LocalOperator(Path(directory))


def test_installed_cli_restart_and_separate_roles():
    with TemporaryDirectory() as directory:
        work = Path(directory)
        keys, state = work / "keys", work / "store"
        provision = ["provision", "--directory", keys, "--history-id", HISTORY]
        created = cli("operator", *provision)
        cli("operator", *provision, error="ALREADY_EXISTS")
        trust, pin = keys / "trust.cbor", created["trust_sha256"]
        assert sha256_bytes(trust.read_bytes()).hex() == pin
        common = ["--trust", trust, "--trust-sha256", pin]
        run = [*common, "--state", state, "--executor-key", keys / "executor.key"]
        assert keys.stat().st_mode & 0o777 == 0o700
        for role in ("root", "issuer", "executor"):
            assert (keys / f"{role}.key").stat().st_mode & 0o777 == 0o600
        (keys / "root.key").rename(work / "offline.key")
        cli("operator", "init", *run)
        cli("operator", "init", *run, error="ALREADY_EXISTS")
        for name, data in (("grant", DATA), ("conflict", bytes(8))):
            cli(
                "operator",
                "issue",
                *common,
                "--issuer-key",
                keys / "issuer.key",
                "--nonce",
                NONCE,
                "--input-hex",
                data.hex(),
                "--out",
                work / name,
            )
        (keys / "issuer.key").rename(work / "issued.key")
        for name in ("bundle", "retry"):
            assert (
                cli("operator", "run", *run, "--grant", work / "grant", "--out", work / name)["reported_output_hex"]
                == "2a000000"
            )
        assert (work / "bundle").read_bytes() == (work / "retry").read_bytes()
        cli("operator", "run", *run, "--grant", work / "conflict", "--out", work / "bad", error="IDEMPOTENCY_CONFLICT")
        assert not (work / "bad").exists()
        (keys / "executor.key").rename(work / "retired.key")
        report = verify(work / "bundle", trust, pin)
        assert report["policy_digest"] == created["policy_digest"]
        assert report["trust_sha256"] == pin and report["mode"] == "offline_operator"
        assert report["locally_pinned_policy"] and report["replay_verified"]
        assert report["assertions"][0]["replayed_output_hex"] == "2a000000"
        for flag in (
            "public_test_keys",
            "operational_authority",
            "independence_proven",
            "execution_verified",
            "historical_execution_verified",
            "history_complete",
            "proof_verified",
        ):
            assert report[flag] is False


def test_requires_separate_local_selection(local):
    bundle = local.append("one")
    alternate = local.folder / "alternate"
    alternate.mkdir()
    other = LocalOperator(alternate)
    candidate = other.append("self-selected")
    assert other.verify(candidate)["replay_verified"]
    local.verify(candidate, error="ERR_OPERATOR_TRUST")
    verify(candidate, other.trust, local.pin, error="ERR_OPERATOR_TRUST")
    verify(bundle, local.folder / "absent", local.pin, error="ERR_HISTORY_MISSING")
    local.verify(bundle, expected="0" * 32, error="ERR_OPERATOR_TRUST")
    with pytest.raises(profile.PilotError, match="TRUST_PIN_MISMATCH"):
        operator.load_trust(other.trust, local.pin)
    with pytest.raises(profile.PilotError, match="INVALID_SIGNATURE"):
        other.append("cross-store", state=local.state)
    result = subprocess.run(
        [VERIFY, "verify-operator-history", "--bundle", bundle, "--history-id", HISTORY],
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert result.returncode != 0 and not result.stdout and b"--trust" in result.stderr


def test_role_confusion_and_unsafe_key_files(local):
    with pytest.raises(profile.PilotError, match="ROLE_KEY_MISMATCH"):
        operator.issue(local.scope, local.keys / "executor.key", NONCE, DATA)
    with pytest.raises(profile.PilotError, match="EXECUTOR_KEY_MISMATCH"):
        producer.Executor(local.scope, operator.load_key(local.keys / "issuer.key", local.scope.issuer))
    key = local.keys / "executor.key"
    link = local.folder / "link"
    link.symlink_to(key)
    with pytest.raises(OSError):
        operator.load_key(link, local.scope.executor)
    key.chmod(0o644)
    with pytest.raises(profile.PilotError, match="UNSAFE_KEY_FILE"):
        operator.load_key(key, local.scope.executor)


@pytest.mark.parametrize("mutation", ["duplicate", "fixture", "swap", "forged", "unknown"])
def test_invalid_local_config_even_with_matching_file_hash(local, mutation):
    pins = profile.canonical(local.trust.read_bytes())
    if mutation == "duplicate":
        pins["root"] = pins["issuer"]
    elif mutation == "fixture":
        pins["executor"] = profile.ISSUER
    elif mutation == "swap":
        pins["executor"], pins["issuer"] = pins["issuer"], pins["executor"]
    elif mutation == "forged":
        pins["policy_signature"] = bytes(64)
    else:
        pins["fallback"] = True
    path = local.folder / "bad-trust"
    raw = encode_cbor(pins)
    path.write_bytes(raw)
    pin = sha256_bytes(raw).hex()
    with pytest.raises(profile.PilotError):
        operator.load_trust(path, pin)
    verify(local.append("one"), path, pin, error="ERR_")


@pytest.mark.parametrize(
    "field,value",
    [
        ("mode", "qualification"),
        ("profile", "ailee-execution-history/1"),
        ("history_id", "2" * 32),
        ("artifact_sha256", bytes(32)),
        ("network", "other"),
        ("epoch", 2),
        ("algorithm", "other"),
        ("abi", "other"),
        ("operation", "mul"),
        ("max_events", 17),
        ("node_majors", [24, 28]),
        ("engine", "other"),
        ("limits", {**profile.policy()["limits"], "imports": 1}),
    ],
)
def test_even_root_signed_scope_changes_are_rejected(local, field, value):
    bundle = local.append("one")
    doc = profile.canonical(bundle.read_bytes())
    doc["policy"][field] = value
    root = operator.load_key(local.keys / "root.key", local.scope.root)
    pins = profile.canonical(local.trust.read_bytes())
    pins["policy_digest"] = profile.digest("policy", doc["policy"])
    pins["policy_signature"] = doc["policy_signature"] = root.sign(profile.message("policy", doc["policy"]))
    bundle.write_bytes(encode_cbor(doc))
    local.verify(bundle, error="ERR_OPERATOR_TRUST")
    path = local.folder / "broader"
    raw = encode_cbor(pins)
    path.write_bytes(raw)
    pin = sha256_bytes(raw).hex()
    with pytest.raises(profile.PilotError, match="UNTRUSTED_POLICY"):
        operator.load_trust(path, pin)
    verify(bundle, path, pin, error="local policy differs from allowed offline scope")


def test_no_downgrade_or_mixed_grants(local):
    bundle = local.append("one")
    local.verify(FIXTURE, error="ERR_OPERATOR_TRUST")
    local.verify(bundle, "--qualification", error="unexpected argument")
    for command in ("verify-execution-assertions", "verify-execution-replay"):
        result = subprocess.run(
            [VERIFY, command, "--qualification", "--history-id", HISTORY, "--bundle", bundle],
            capture_output=True,
            timeout=10,
            check=False,
        )
        assert result.returncode == 1 and not result.stdout and b"ERR_HISTORY_POLICY" in result.stderr
    public = producer.issue(HISTORY, NONCE, DATA, qualification=True)
    with pytest.raises(profile.PilotError, match="INVALID_REQUEST"):
        producer.dispatch(local.state, HISTORY, public, local.executor)
    doc = profile.canonical(bundle.read_bytes())
    doc["events"][0]["grant"] = profile.canonical(public)
    doc["head"] = profile.digest("event", doc["events"][0])
    bundle.write_bytes(encode_cbor(doc))
    local.verify(bundle, error="ERR_")


@pytest.mark.parametrize("role", ["issuer", "executor"])
def test_wrong_signing_role(local, role):
    bundle = local.append("one")
    doc = profile.canonical(bundle.read_bytes())
    event = doc["events"][0]
    if role == "issuer":
        event["grant"]["signature"] = local.executor.key.sign(profile.message("request", event["grant"]["request"]))
    else:
        issuer = operator.load_key(local.keys / "issuer.key", local.scope.issuer)
        event["signature"] = issuer.sign(profile.message("receipt", event["receipt"]))
    doc["head"] = profile.digest("event", event)
    bundle.write_bytes(encode_cbor(doc))
    local.verify(bundle, error="ERR_SIGNATURE_INVALID")
