"""Cross-check the untrusted file boundary through the independent Rust CLI."""

import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import producer
from pilots.execution_history.profile import canonical, check_history, digest, receipt

ROOT = Path(__file__).resolve().parents[3]
SDK = ROOT / "sdk/ailee-verify"
VERIFY = os.environ.get("AILEE_VERIFY_BIN", SDK / "target/debug/ailee-verify")
FIXTURE = SDK / "tests/fixtures/execution-history-v1/two-events.cbor"
HISTORY = "0123456789abcdef0123456789abcdef"


def verify(path, command="verify-execution-assertions"):
    return subprocess.run(
        [VERIFY, command, "--qualification", "--history-id", HISTORY, "--bundle", path],
        capture_output=True,
        timeout=10,
        check=False,
    )


def accepted(path):
    result = verify(path)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["assessment"] == "authenticated_fixture_assertions"
    assert report["execution_verified"] is False
    assert report["proof_verified"] is False
    assert report["operational_authority"] is False
    assert report["history_complete"] is False
    return report


def rejected(path, raw, error=b"ERR_"):
    path.write_bytes(raw)
    for command in ("verify-execution-assertions", "verify-execution-replay"):
        result = verify(path, command)
        assert result.returncode != 0
        assert not result.stdout
        assert result.stderr.startswith(error), result.stderr


def test_worker_rejects_hex_aliases_and_unpinned_code():
    node = shutil.which("node")
    assert node is not None
    worker = Path(producer.__file__).with_name("worker.cjs")
    module = producer.ARTIFACT.hex()
    data = bytes.fromhex("1100000019000000")
    valid = subprocess.run(
        [node, "--no-addons", worker, module], input=data, env={}, capture_output=True, timeout=5, check=False
    )
    assert valid.returncode == 0 and valid.stdout[:4] == (42).to_bytes(4, "little")
    for code, payload in ((module + "z", data), (module, data[:-1]), (module, data + b"1"), (module[:-4] + "6c0b", data)):
        child = subprocess.run(
            [node, "--no-addons", worker, code], input=payload, env={}, capture_output=True, timeout=5, check=False
        )
        assert child.returncode != 0 and child.stdout == b""


def test_real_cli_restart_and_limited_prefix(tmp_path):
    state = tmp_path / "store.db"
    common = ["--qualification", "--state", state, "--history-id", HISTORY]
    cmd = [sys.executable, "-B", "-m", "pilots.execution_history"]

    def invoke(*args):
        return subprocess.run([*cmd, *args], capture_output=True, timeout=10, check=False)

    def run(n, data, path):
        return invoke("run", *common, "--nonce", f"{n:032x}", "--input-hex", data, "--out", path)

    assert invoke("init", *common[1:]).returncode != 0
    assert not state.exists()
    assert invoke("init", *common).returncode == 0
    first, second, retry, conflict = (tmp_path / name for name in ("one", "two", "retry", "conflict"))
    assert run(1, "1100000019000000", first).returncode == 0
    assert run(2, "ffffffff01000000", second).returncode == 0
    assert run(1, "1100000019000000", retry).returncode == 0
    assert first.read_bytes() == retry.read_bytes()
    assert accepted(first)["count"] == 1  # A withheld suffix cannot be discovered from a prefix alone.
    report = accepted(second)
    assert report["count"] == 2
    assert [e["reported_output_hex"] for e in report["assertions"]] == ["2a000000", "00000000"]
    replay = verify(second, "verify-execution-replay")
    assert replay.returncode == 0, replay.stderr
    assert json.loads(replay.stdout)["replay_verified"] is True
    if report["assertions"][0]["node_version"] == "24.3.0":
        assert second.read_bytes() == FIXTURE.read_bytes()
    result = run(2, "0000000000000000", conflict)
    assert result.returncode != 0 and not result.stdout and not conflict.exists()
    assert json.loads(result.stderr) == {"error": "IDEMPOTENCY_CONFLICT", "execution_verified": False}
    assert run(1, "1100000019000000", second).returncode != 0
    assert accepted(second)["count"] == 2


@pytest.fixture
def bundle():
    return canonical(FIXTURE.read_bytes())


def sign_last(bundle):
    event = bundle["events"][-1]
    event["signature"] = producer._sign("executor", "receipt", event["receipt"])
    bundle["head"] = digest("event", event)


def reject_both(tmp_path, bundle, code=b"ERR_"):
    with pytest.raises(ValueError):
        check_history(bundle, HISTORY)
    rejected(tmp_path / "bad.cbor", encode_cbor(bundle), code)


@pytest.mark.parametrize(
    "field,value",
    [
        ("mode", "operational"),
        ("profile", "ailee-execution-history/2"),
        ("network", "mainnet"),
        ("epoch", True),
        ("algorithm", "none"),
        ("executor", bytes(32)),
        ("engine", "simulator"),
        ("operation", "mul"),
        ("max_events", 17),
        ("abi", "float"),
        ("node_majors", [18]),
    ],
)
def test_even_resigned_policies_cannot_change_trust(tmp_path, bundle, field, value):
    bundle["policy"][field] = value
    bundle["policy_signature"] = producer._sign("root", "policy", bundle["policy"])
    reject_both(tmp_path, bundle, b"ERR_HISTORY_POLICY")


@pytest.mark.parametrize(
    "mutation",
    [
        "unknown",
        "policy_sig",
        "limits",
        "aliased_keys",
        "artifact",
        "local_index",
        "input",
        "input_hash",
        "grant_sig",
        "receipt_sig",
        "head",
        "reorder",
        "omit_first",
        "empty",
        "too_many",
        "other_history",
        "wrong_issuer",
        "spliced_grant",
        "duplicate_slot",
        "edited_output",
        "rehashed_output",
        "extra_claim",
        "missing_artifact",
    ],
)
def test_bad_binding_never_authenticates(tmp_path, bundle, mutation):
    events = bundle["events"]
    first, last = events
    grant = last["grant"]
    body = last["receipt"]
    if mutation == "unknown":
        bundle["verified"] = True
    elif mutation == "policy_sig":
        bundle["policy_signature"] = bytes(64)
    elif mutation in ("limits", "aliased_keys"):
        policy = bundle["policy"]
        if mutation == "limits":
            policy["limits"]["guest_pages"] = 1
        else:
            policy["executor"] = policy["issuer"]
        bundle["policy_signature"] = producer._sign("root", "policy", policy)
    elif mutation == "artifact":
        bundle["artifact"] = bundle["artifact"][:-2] + b"\x6c\x0b"  # replace i32.add with i32.mul
        assert encode_cbor(bundle) == FIXTURE.with_name("altered-module.cbor").read_bytes()
    elif mutation == "local_index":
        # Still interpretable within the private grammar, outside the policy catalog.
        bundle["artifact"] = bundle["artifact"][:-3] + b"\x00\x6a\x0b"
    elif mutation == "input":
        grant["request"]["input"] = bytes(8)
    elif mutation == "input_hash":
        grant["request"]["input_sha256"] = bytes(32)
    elif mutation == "grant_sig":
        grant["signature"] = bytes(64)
    elif mutation == "receipt_sig":
        last["signature"] = bytes(64)
        bundle["head"] = digest("event", last)
    elif mutation == "head":
        bundle["head"] = bytes(32)
    elif mutation == "reorder":
        events.reverse()
    elif mutation == "omit_first":
        events.pop(0)
    elif mutation == "empty":
        events.clear()
    elif mutation == "too_many":
        events.extend([last] * 15)
    elif mutation == "other_history":
        grant["request"]["history_id"] = "f" * 32
        grant["signature"] = producer._sign("issuer", "request", grant["request"])
    elif mutation == "wrong_issuer":
        grant["signature"] = producer._sign("root", "request", grant["request"])
    elif mutation == "spliced_grant":
        last["grant"] = first["grant"]
    elif mutation == "duplicate_slot":
        last["grant"] = first["grant"]
        last["receipt"] = receipt(first["grant"], 2, digest("event", first), "24.3.0", b"\x2a\0\0\0")
        sign_last(bundle)
    elif mutation in ("edited_output", "rehashed_output"):
        body["output"] = b"lie!"
        if mutation == "rehashed_output":
            body["output_sha256"] = sha256_bytes(body["output"])
        bundle["head"] = digest("event", last)
    elif mutation == "extra_claim":
        body["execution_verified"] = True
        sign_last(bundle)
    elif mutation == "missing_artifact":
        del bundle["artifact"]
    else:
        pytest.fail(mutation)
    error = b"ERR_HISTORY_MISSING" if mutation in ("empty", "missing_artifact") else b"ERR_"
    if mutation == "too_many":
        error = b"ERR_CBOR_ARRAY_LIMIT"
    reject_both(tmp_path, bundle, error)


@pytest.mark.parametrize(
    "field,value",
    [
        ("sequence", True),
        ("sequence", 1),
        ("previous", bytes(32)),
        ("grant_digest", bytes(32)),
        ("slot_key", "0" * 64),
        ("idempotency_key", "0" * 64),
        ("outcome", "verified"),
        ("output", bytes(5)),
        ("output_sha256", bytes(32)),
        ("node_version", "18.0.0"),
        ("node_version", "24.03.0"),
    ],
)
def test_even_resigned_receipts_must_bind(tmp_path, bundle, field, value):
    bundle["events"][-1]["receipt"][field] = value
    sign_last(bundle)
    reject_both(tmp_path, bundle)


def test_authenticated_lie_is_never_execution_verification(tmp_path, bundle):
    body = bundle["events"][-1]["receipt"]
    body["output"] = b"lie!"
    body["output_sha256"] = sha256_bytes(body["output"])
    sign_last(bundle)
    check_history(bundle, HISTORY)
    path = tmp_path / "signed-lie.cbor"
    path.write_bytes(encode_cbor(bundle))
    report = accepted(path)
    assert report["replay"] == "not_performed"
    assert report["assertions"][-1]["reported_output_hex"] == b"lie!".hex()
    assert path.read_bytes() == FIXTURE.with_name("signed-false-output.cbor").read_bytes()
    replay = verify(path, "verify-execution-replay")
    assert replay.returncode != 0 and not replay.stdout
    assert replay.stderr.startswith(b"ERR_REPLAY_OUTPUT_MISMATCH: event 2")
    assert b"6c696521" in replay.stderr and b"00000000" in replay.stderr


def test_rejects_noncanonical_and_unbounded_cbor(tmp_path):
    raw = FIXTURE.read_bytes()
    assert raw[0] == 0xA6
    for bad in (
        raw[:-1],
        raw + b"\0",
        b"\xb8\x06" + raw[1:],
        b"\xd2" + raw,
        b"\xa2\x61a\x01\x61a\x02",
        b"\x81" * 18 + b"\x01",
        b"x" * 32769,
    ):
        with pytest.raises(ValueError):
            canonical(bad)
        rejected(tmp_path / "invalid.cbor", bad)


def test_checks_every_event_after_authenticating_the_whole_prefix(tmp_path, bundle):
    first, last = bundle["events"]
    body = first["receipt"]
    body["output"] = bytes(4)
    body["output_sha256"] = sha256_bytes(body["output"])
    first["signature"] = producer._sign("executor", "receipt", body)
    last["receipt"]["previous"] = digest("event", first)
    sign_last(bundle)
    path = tmp_path / "false-first.cbor"
    path.write_bytes(encode_cbor(bundle))
    assert accepted(path)["count"] == 2
    replay = verify(path, "verify-execution-replay")
    assert replay.returncode != 0 and not replay.stdout
    assert replay.stderr.startswith(b"ERR_REPLAY_OUTPUT_MISMATCH: event 1")

    # A bad tail or head must prevent *any* replay verdict, even on the first event.
    correct_head = bundle["head"]
    bundle["head"] = bytes(32)
    rejected(path, encode_cbor(bundle), b"ERR_HISTORY_INVALID: incorrect history head")
    bundle["head"] = correct_head
    last["signature"] = bytes(64)
    bundle["head"] = digest("event", last)
    rejected(path, encode_cbor(bundle), b"ERR_SIGNATURE_INVALID")


def test_replays_full_16_event_node_history_with_wrapping_and_endianness(tmp_path):
    state = tmp_path / "state.db"
    producer.initialize(state, HISTORY, qualification=True)
    expected = []
    for x in (0, 0x01020304, 0x7FFFFFFF, 0xFFFFFFFF):
        for y in (0, 1, 0x80000000, 0xFFFFFFFF):
            data = struct.pack("<II", x, y)
            expected.append(struct.pack("<I", (x + y) & 0xFFFFFFFF).hex())
            grant = producer.issue(HISTORY, f"{len(expected):032x}", data, qualification=True)
            raw = producer.submit(state, HISTORY, grant, qualification=True)
    path = tmp_path / "full.cbor"
    path.write_bytes(raw)
    replay = verify(path, "verify-execution-replay")
    assert replay.returncode == 0, replay.stderr
    result = json.loads(replay.stdout)
    assert result["replay_verified"] is True
    assert result["count"] == 16
    assert [event["replayed_output_hex"] for event in result["assertions"]] == expected
    assert [event["reported_output_hex"] for event in result["assertions"]] == expected


def test_qualification_policy_error_still_precedes_signature_shape(tmp_path):
    doc = canonical(FIXTURE.read_bytes())
    doc["policy"]["root"] = bytes(32)
    doc["policy_signature"] = bytes(32)
    rejected(
        tmp_path / "two-faults", encode_cbor(doc), b"ERR_HISTORY_POLICY: unrecognized qualification key or policy\n"
    )
