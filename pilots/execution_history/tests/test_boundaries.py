"""Combine untrusted outer encodings, pinned roles and a concurrent witness."""

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import operator, profile
from pilots.execution_history.tests.operator_support import cli


def test_nonminimal_map_encoding_at_each_external_input(local):
    def wider(raw):
        assert 0xA0 <= raw[0] < 0xB8
        return b"\xb8" + bytes([raw[0] - 0xA0]) + raw[1:]

    one = local.append("one")
    _, prior = local.retain(one)
    witness = local.folder / "observer"
    common = ["--directory", witness, "--trust", local.trust, "--trust-sha256", local.pin]
    public = cli("witness", "init", *common)["witness_key"]
    signature = local.folder / "one.sig"
    cli("witness", "sign", *common, "--witness-key", public, "--bundle", one, "--out", signature)
    args = [*prior, "--witness", signature, "--witness-key", public]
    assert local.verify(one, *args)["complete_through_retained_head"]
    destination = local.folder / "refused"
    for path in (one, prior[1], signature, local.trust):
        saved = path.read_bytes()
        altered = wider(saved)
        path.write_bytes(altered)
        with pytest.raises(ValueError):
            profile.canonical(altered)
        if path == local.trust:
            with pytest.raises(ValueError):
                operator.load_trust(local.trust, sha256_bytes(altered).hex())
        local.verify(one, *args, "--checkpoint-out", destination, error="ERR_CBOR_NONCANONICAL_INT")
        assert not destination.exists()
        path.write_bytes(saved)


def test_concurrent_witness_commits_only_one_signed_fork(local):
    a = local.append("left")
    b = local.append("right", data=bytes(8), state=local.new_store("other.db"))
    observer = local.folder / "observer"
    common = ["--directory", observer, "--trust", local.trust, "--trust-sha256", local.pin]
    public = cli("witness", "init", *common)["witness_key"]

    def request(path):
        target = path.with_suffix(".sig")
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pilots.execution_history.witness",
                "sign",
                *common,
                "--witness-key",
                public,
                "--bundle",
                path,
                "--out",
                target,
            ],
            timeout=10,
            capture_output=True,
            check=False,
        )
        return result.returncode, path, target, result

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = sorted(pool.map(request, [a, b]), key=lambda r: r[0])
    assert [r[0] for r in results] == [0, 1]
    (_, winner, signed, _), (_, loser, absent, failure) = results
    assert not absent.exists() and not failure.stdout
    assert json.loads(failure.stderr)["error"] == "WITNESS_FORK"
    assert (
        local.verify(winner, "--witness", signed, "--witness-key", public)["witness_evidence"]
        == "pinned_signature_matched"
    )
    code, _, _, retry = request(loser)
    assert code == 1 and json.loads(retry.stderr)["error"] == "WITNESS_FORK"
