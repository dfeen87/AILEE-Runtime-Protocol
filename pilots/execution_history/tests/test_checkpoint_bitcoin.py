"""Synthetic low-difficulty evidence must never be promoted to a trusted anchor."""

import json
import struct
import subprocess

from ailee_interop.crypto import sha256_bytes

from pilots.execution_history.tests.operator_support import VERIFY


def double_hash(data):
    return sha256_bytes(sha256_bytes(data))


def synthetic_header(previous, merkle, timestamp):
    prefix = struct.pack("<I", 1) + previous + merkle + struct.pack("<II", timestamp, 0x207FFFFF)
    for nonce in range(1024):
        raw = prefix + struct.pack("<I", nonce)
        block = double_hash(raw)
        if int.from_bytes(block, "little") <= (0x7FFFFF << 232):
            return raw.hex(), block
    raise AssertionError("synthetic nonce budget exhausted")


def synthetic_anchor(commitment):
    # Dummy outpoint, zero-value OP_RETURN, no valid spend and no broadcasting.
    tx = (
        bytes.fromhex("0200000001")
        + b"\x11" * 32
        + bytes(5)
        + b"\xff" * 4
        + b"\x01"
        + bytes(8)
        + bytes.fromhex("226a20")
        + bytes.fromhex(commitment)
        + bytes(4)
    )
    sibling = b"\x99" * 32
    first, block = synthetic_header(b"\x01" * 32, double_hash(double_hash(tx) + sibling), 1700000000)
    last, tip = synthetic_header(block, b"\x22" * 32, 1700000600)
    return {
        "commitment_hex": commitment,
        "anchor_tx_hex": tx.hex(),
        "merkle_branch_hex": [sibling.hex()],
        "tx_index": 0,
        "headers_hex": [first, last],
        "anchor_header_index": 0,
        "required_confirmations": 2,
    }, tip[::-1].hex()


def test_consistent_synthetic_evidence_cannot_establish_pinned_inclusion(local):
    one = local.append("one")
    digest = local.verify(one)["checkpoint_digest"]
    anchor, tip = synthetic_anchor(digest)
    path = local.folder / "bitcoin.json"
    path.write_text(json.dumps(anchor))
    # Existing evidence-only interface can check the isolated commitment/tx/Merkle/header path.
    result = subprocess.run(
        [VERIFY, "verify-bitcoin-anchor", "--bundle", path],
        capture_output=True,
        timeout=10,
        check=True,
        env={"PATH": ""},
        cwd=local.folder,
    )
    report = json.loads(result.stdout)
    assert report["verified"] and report["commitment_hex"] == digest and report["confirmations"] == 2
    assert not report["mainnet_anchored"] and not report["consensus_or_freshness_independently_verified"]
    bad = local.folder / "never"
    args = ["--bitcoin-bundle", path, "--trusted-mainnet-tip", tip]
    for partial in (args[:2], args[2:], ["--minimum-confirmations", "2"]):
        local.verify(one, *partial, error="ERR_HISTORY_MISSING")
    local.verify(one, *args, "--checkpoint-out", bad, error="header target exceeds mainnet pow limit")
    assert not bad.exists()
    local.verify(one, *args[:3], "0" * 64, error="tip does not match")
    local.verify(one, *args, "--minimum-confirmations", "3", error="ERR_BTC_CONFIRMATIONS")
    local.verify(one, *args, "--minimum-confirmations", "0", error="ERR_SCHEMA")
    two = local.append("two", "2" * 32)
    local.verify(two, *args, error="does not match current checkpoint digest")
    path.unlink()
    local.verify(one, *args, error="ERR_HISTORY_MISSING")


def test_bitcoin_closed_schema_and_limits(local):
    one = local.append("one")
    anchor, tip = synthetic_anchor(local.verify(one)["checkpoint_digest"])
    path = local.folder / "bitcoin.json"
    args = ["--bitcoin-bundle", path, "--trusted-mainnet-tip", tip]
    for mutation in (
        {"trusted_mainnet_tip": tip},
        {"headers_hex": anchor["headers_hex"] * 129},
        {"merkle_branch_hex": ["0" * 64] * 33},
        {"anchor_tx_hex": "00" * 65537},
        {"anchor_header_index": True},
        {"commitment_hex": "0" * 64},
    ):
        path.write_text(json.dumps({**anchor, **mutation}))
        local.verify(one, *args, error="ERR_CHECKPOINT_BITCOIN")
    path.write_text('{"tx_index":0,' + json.dumps(anchor)[1:])
    local.verify(one, *args, error="ERR_CHECKPOINT_BITCOIN")
    path.write_bytes(bytes(256 * 1024 + 1))
    local.verify(one, *args, error="ERR_HISTORY_READ")
