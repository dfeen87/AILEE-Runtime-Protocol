"""Unit and boundary tests for the ailee-history-interchange/1 contract."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes

from pilots.execution_history import profile as h
from pilots.execution_history.tests.test_checkpoint_bitcoin import synthetic_anchor
from pilots.interchange import vectors
from pilots.interchange.contract import (
    MAX_BITCOIN_ANCHOR_BYTES,
    MAX_PACKAGE_BYTES_NO_ANCHOR,
    InterchangeError,
    atomic_write_new,
    decode_strict_cbor,
    encode_strict_cbor,
    make_checkpoint,
    manifest_digest,
    parse_bitcoin_anchor,
    parse_package,
)


def _base_env() -> dict:
    raw = (vectors.DESTINATION / "catalog-one-prefix.cbor").read_bytes()
    return decode_strict_cbor(raw, max_bytes=MAX_PACKAGE_BYTES_NO_ANCHOR, max_array_items=h.MAX_EVENTS, max_map_entries=32)


def test_non_anchor_package_above_36kib_rejected():
    env = _base_env()
    # Inflate with a valid-length bundle? Easier: pad manifest with invalid large field triggers FIELDS,
    # so construct an oversized non-anchor raw CBOR byte string > 36864 with valid envelope keys.
    env["bundle"] = env["bundle"] + b"\x00" * (MAX_PACKAGE_BYTES_NO_ANCHOR)
    raw = encode_strict_cbor(env, max_bytes=200_000, max_array_items=h.MAX_EVENTS, max_map_entries=32)
    assert len(raw) > MAX_PACKAGE_BYTES_NO_ANCHOR
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_SIZE"):
        parse_package(raw)


def test_inner_bundle_duplicate_key_and_epoch_bool_rejected():
    env = _base_env()
    # Inject duplicate key into raw inner bundle map header
    bundle_raw = env["bundle"]
    head_pair = encode_cbor("head") + encode_cbor(env["manifest"]["head"])
    assert bundle_raw.startswith(b"\xa6" + head_pair)
    dup_bundle = b"\xa7" + head_pair + bundle_raw[1:]
    mut = dict(env)
    mut["bundle"] = dup_bundle
    mut["manifest"] = {**env["manifest"], "bundle_sha256": sha256_bytes(dup_bundle), "bundle_bytes": len(dup_bundle)}
    mut["manifest_digest"] = manifest_digest(mut["manifest"])
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_DUPLICATE_KEY"):
        parse_package(encode_strict_cbor(mut, max_bytes=100_000, max_array_items=h.MAX_EVENTS, max_map_entries=32))

    # Boolean True masquerading as integer epoch 1
    mut2 = dict(env)
    mut2["manifest"] = {**env["manifest"], "epoch": True}
    mut2["manifest_digest"] = manifest_digest(mut2["manifest"])
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_EPOCH_MISMATCH"):
        parse_package(encode_strict_cbor(mut2, max_bytes=100_000, max_array_items=h.MAX_EVENTS, max_map_entries=32))


def test_operator_key_id_mismatch_and_noncanonical_inner_bundle():
    env = _base_env()
    mut = dict(env)
    mut["manifest"] = {**env["manifest"], "operator_key_id": bytes(32)}
    mut["manifest_digest"] = manifest_digest(mut["manifest"])
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_MANIFEST_MISMATCH"):
        parse_package(encode_strict_cbor(mut, max_bytes=100_000, max_array_items=h.MAX_EVENTS, max_map_entries=32))

    # Noncanonical integer map length on inner bundle
    bundle_raw = env["bundle"]
    bad_bundle = b"\xb8\x06" + bundle_raw[1:]
    mut2 = dict(env)
    mut2["bundle"] = bad_bundle
    mut2["manifest"] = {**env["manifest"], "bundle_sha256": sha256_bytes(bad_bundle), "bundle_bytes": len(bad_bundle)}
    mut2["manifest_digest"] = manifest_digest(mut2["manifest"])
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_CBOR"):
        parse_package(encode_strict_cbor(mut2, max_bytes=100_000, max_array_items=h.MAX_EVENTS, max_map_entries=32))


@pytest.mark.parametrize(
    "mutator",
    [
        lambda a: json.dumps({**a, "extra": 1}),
        lambda a: json.dumps({k: v for k, v in a.items() if k != "tx_index"}),
        lambda a: '{"tx_index":0,' + json.dumps(a)[1:],
        lambda a: json.dumps({**a, "tx_index": 1.0}),
        lambda a: json.dumps({**a, "tx_index": True}),
        lambda a: json.dumps({**a, "tx_index": 1 << 32}),
        lambda a: json.dumps({**a, "commitment_hex": a["commitment_hex"].upper()}),
        lambda a: json.dumps({**a, "commitment_hex": "0" * 64}),
        lambda a: json.dumps({**a, "anchor_tx_hex": ""}),
        lambda a: json.dumps({**a, "anchor_tx_hex": "AA"}),
        lambda a: json.dumps({**a, "anchor_tx_hex": "00" * 65537}),
        lambda a: json.dumps({**a, "merkle_branch_hex": ["0" * 64] * 33}),
        lambda a: json.dumps({**a, "headers_hex": []}),
        lambda a: json.dumps({**a, "headers_hex": [a["headers_hex"][0][:158]]}),
        lambda a: json.dumps({**a, "headers_hex": a["headers_hex"] * 129}),
        lambda a: json.dumps({**a, "anchor_header_index": 2}),
        lambda a: json.dumps({**a, "required_confirmations": 0}),
        lambda a: json.dumps(a) + " trailing",
        lambda _: "[]",
        lambda _: '{"x": NaN}',
    ],
)
def test_strict_bitcoin_anchor_validation(mutator):
    _, _, cp_digest = make_checkpoint(vectors.HISTORY_ID, bytes(32), 1, bytes(32))
    anchor, _ = synthetic_anchor(cp_digest.hex())
    raw = mutator(anchor).encode("utf-8")
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_ANCHOR_INVALID"):
        parse_bitcoin_anchor(raw, cp_digest)


def test_bitcoin_anchor_size_limit_and_valid_pass():
    _, _, cp_digest = make_checkpoint(vectors.HISTORY_ID, bytes(32), 1, bytes(32))
    anchor, _ = synthetic_anchor(cp_digest.hex())
    raw = json.dumps(anchor).encode("utf-8")
    assert parse_bitcoin_anchor(raw, cp_digest)["commitment_hex"] == cp_digest.hex()
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_ANCHOR_INVALID"):
        parse_bitcoin_anchor(b" " * (MAX_BITCOIN_ANCHOR_BYTES + 1), cp_digest)


def test_atomic_write_new_cleans_up_on_interrupted_write(tmp_path: Path, monkeypatch):
    target = tmp_path / "export.cbor"
    real_fsync = __import__("os").fsync

    def fail_fsync(fd):
        raise OSError("simulated power loss")

    monkeypatch.setattr("os.fsync", fail_fsync)
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_FILE"):
        atomic_write_new(target, b"partial-data")
    monkeypatch.setattr("os.fsync", real_fsync)
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []
    atomic_write_new(target, b"complete")
    assert target.read_bytes() == b"complete"
    with pytest.raises(InterchangeError, match="ERR_INTERCHANGE_FILE"):
        atomic_write_new(target, b"overwrite-attempt")
    assert target.read_bytes() == b"complete"
