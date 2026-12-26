"""Catalog API evidence must remain bound to independently pinned trust."""

import hashlib

from pilots.execution_history.tests.operator_support import verify as verify_history
from pilots.runtime_execution import profile as catalog
from pilots.runtime_execution.tests.test_api_e2e import post, server, verify
from pilots.runtime_execution.tests.test_catalog_api_e2e import CatalogOperator, issue


def test_catalog_trust_substitution_and_nonminimal_encoding(tmp_path):
    original_dir = tmp_path / "original"
    alternate_dir = tmp_path / "alternate"
    original_dir.mkdir(mode=0o700)
    alternate_dir.mkdir(mode=0o700)
    original = CatalogOperator(original_dir)
    alternate = CatalogOperator(alternate_dir)
    assert original.scope.history_id == alternate.scope.history_id
    assert original.pin != alternate.pin
    with server(original, tmp_path, "trust") as (_, port):
        assert post(port, issue(original, "11" * 16, catalog.ADD))[0] == 200
        status, raw = post(port, issue(original, "22" * 16, catalog.MUL))
        assert status == 200
    assert verify(original, tmp_path, raw, "api.cbor")["replay_verified"] is True
    bundle = tmp_path / "api.cbor"
    checkpoint = tmp_path / "good.checkpoint"
    report = verify_history(bundle, original.trust, original.pin, "--checkpoint-out", checkpoint)
    assert report["replay_verified"] is True and checkpoint.is_file()

    trust_raw = original.trust.read_bytes()
    assert 0xA0 <= trust_raw[0] < 0xB8
    widened = b"\xb8" + bytes([trust_raw[0] - 0xA0]) + trust_raw[1:]
    nonminimal = tmp_path / "nonminimal.cbor"
    nonminimal.write_bytes(widened)
    # Hashing the altered bytes does not make their encoding canonical.
    cases = [
        (alternate.trust, original.pin, "ERR_OPERATOR_TRUST"),
        (alternate.trust, alternate.pin, "ERR_OPERATOR_TRUST"),
        (nonminimal, hashlib.sha256(widened).hexdigest(), "ERR_CBOR_NONCANONICAL_INT"),
    ]
    for index, (trust, pin, error) in enumerate(cases):
        rejected = tmp_path / f"reject-{index}.checkpoint"
        verify_history(bundle, trust, pin, "--checkpoint-out", rejected, error=error)
        assert not rejected.exists()
