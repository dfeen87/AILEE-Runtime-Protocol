"""49C. Real Core and the standalone verifier are mandatory, never skipped."""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys

import pytest

from pilots.bridge import inclusion as inc
from pilots.bridge.native import compact, sha
from pilots.bridge.tests.regtest import isolated, export, reader, reader_args, select_tip
from pilots.network import components as op

FIXTURE = Path(__file__).with_name("regtest_v1")
D = "74c8b4feeac268683ea90b5687768801b9768146c36ac97c4c898c6533d2e337"
BAD = "ab" * 32


def _check(raw, tip):
    return reader().assess(raw, tip, sha(tip))


def _cli(root, tag, pin, proof):
    cmd = [sys.executable, "-B", "-m", "pilots.bridge.inclusion", *reader_args(reader()),
           "--tip", str(root / (tag + ".tip")), "--tip-sha256", sha(pin)]
    op.atomic_write_new_mode(root / (tag + ".tip"), pin)
    if proof is not None:
        path = root / (tag + ".proof")
        op.atomic_write_new_mode(path, proof)
        cmd.extend(["--attachment", str(path)])
    result = subprocess.run(cmd, capture_output=True, timeout=75)
    assert result.returncode == 0 and not result.stderr, result.stderr
    op.atomic_write_new_mode(root / (tag + ".result"), result.stdout)
    return json.loads(result.stdout)


def test_core_and_independent_cli(tmp_path):
    r = reader()
    digest, stage = r.verify_bridge()
    with isolated() as core:
        empty = _cli(tmp_path, "absent", select_tip(core), None)
        assert empty["status"] == "absent" and not empty["inclusion_verified"]
        tx, block = core.anchor(digest)
        for name, depth, expected in (("one", 1, "regtest_included"), ("three", 3, "regtest_confirmation_qualified")):
            if depth == 3:
                core.mine(2)
            pin = select_tip(core)
            raw = export(core, digest, tx, block)
            report = _cli(tmp_path, name, pin, raw)
            assert (report["commitment"], report["txid"], report["anchor_block_hash"]) == (digest, tx, block)
            assert report["stage_sha256"] == stage and report["confirmations"] == depth
            assert report["status"] == expected and report["tip_hash"] == json.loads(pin)["hash"]
            assert report["inclusion_verified"] and all(report[k] is False for k in inc.NONCLAIMS)
            assert _check(raw, pin) == report
            print("49C", name, compact(report).decode())
        assert replace(r, minimum=4).assess(raw, pin, sha(pin))["status"] == "regtest_included"
    assert r.verify_bridge() == (digest, stage)


def test_wrong_real_outputs_and_uncommitted_witness():
    r = reader()
    digest, _ = r.verify_bridge()
    pins = r.bridge / "pins"
    # Read the two old commitments only after fresh Bridge/1 verification.
    enrollment = json.loads((pins / "enrollment.json").read_bytes())
    raw = inc.evidence._read(r.bridge / "store" / (enrollment["run_id"] + "-a-e1.cbor"))
    envelope = inc.wire.decode_strict_cbor(raw, max_bytes=inc.b.MAX_STAGE)
    manifest = inc.b.parse_manifest(envelope["manifest"])
    with isolated() as core:
        for payload in (manifest["heartbeat"]["local_anchor"], manifest["execution"]["checkpoint_digest"],
                        "ff" + digest, BAD):
            tx, block = core.anchor(payload)
            tip = select_tip(core)
            proof = export(core, digest, tx, block)
            # Real inclusion and valid header, but no exact PUSH32 D output.
            with pytest.raises(ValueError, match="verify-bitcoin-anchor"):
                _check(proof, tip)
            if len(payload) == 64:
                with pytest.raises(ValueError, match="commitment_hex"):
                    _check(export(core, payload, tx, block), tip)
        doc = json.loads(proof)
        raw = bytes.fromhex(doc["anchor_tx_hex"])
        assert raw[4] == 1
        wrapped = raw[:4] + b"\x00\x01" + raw[4:-4] + b"\x01\x20" + bytes.fromhex(digest) + raw[-4:]
        with pytest.raises(ValueError, match="legacy txid"):
            _check(compact(dict(doc, anchor_tx_hex=wrapped.hex())), tip)


@pytest.fixture(scope="module")
def frozen():
    raw = (FIXTURE / "attachment.json").read_bytes()
    tip = (FIXTURE / "tip.json").read_bytes()
    assert sha(raw) == "6f47e3426ca6bc78a3d3f4102be9d4259c37f7069bbadbe8622f942ecf4f5348"
    assert sha(tip) == "aac1ca1c03957c079286a2b5dfdf5e0352252c59838fe4dc9836dd348706b779"
    return raw, tip


def test_frozen_replay_and_independent_pin(frozen):
    raw, pin = frozen
    report = _check(raw, pin)
    assert report["commitment"] == D and report["status"] == "regtest_confirmation_qualified"
    for wrong in (None, BAD):
        with pytest.raises(ValueError, match="tip pin"):
            reader().assess(raw, pin, wrong)
    for change in (dict(height=105), dict(hash=BAD), dict(network="main"), dict(genesis=BAD),
                   dict(verified=True), dict(height=True)):
        with pytest.raises(ValueError):
            _check(raw, compact({**json.loads(pin), **change}))
    for lower in (True, 1, 2, 3.0, 17):
        with pytest.raises(ValueError, match="policy"):
            replace(reader(), minimum=lower).assess(raw, pin, sha(pin))


@pytest.mark.parametrize("edit", [
    dict(commitment_hex=BAD), dict(network="main"), dict(txid=BAD), dict(tx_index=0), dict(tx_index=True),
    dict(anchor_block_hash=BAD), dict(anchor_height=101), dict(merkle_branch_hex=[BAD]),
    dict(headers_hex=[]), dict(headers_hex=["00" * 80] * 17), dict(merkle_branch_hex=[BAD] * 33),
    dict(required_confirmations=1), dict(confirmations=100), dict(verified=True), dict(tip_hash=BAD),
    dict(anchor_tx_hex="00"), dict(anchor_tx_hex="aa" * 8193), dict(taproot_internal_key_hex=BAD),
    dict(version="ailee-bridge-regtest-inclusion/2"), dict(commitment_hex=D.upper()),
])
def test_closed_schema_and_bindings(frozen, edit):
    raw, pin = frozen
    with pytest.raises(ValueError):
        _check(compact({**json.loads(raw), **edit}), pin)


def test_proof_ambiguity_and_limits(frozen):
    raw, pin = frozen
    for bad in (b"", raw + b"\n", raw[:-1], b"[" * 18 + b"]" * 18, bytes(inc.MAX_PROOF + 1),
                b'{"tx_index":1,' + raw[1:], raw.replace(b'"tx_index":1', b'"tx_index":1.0')):
        with pytest.raises(ValueError):
            _check(bad, pin)


def test_native_checks_merkle_linkage_and_pow(frozen):
    raw, pin = frozen
    doc = json.loads(raw)
    # Keep txid consistent with the modified serialization but leave the Merkle proof unchanged.
    tx = bytearray.fromhex(doc["anchor_tx_hex"])
    tx[-1] ^= 1
    altered = dict(doc, anchor_tx_hex=tx.hex(), txid=inc.display_hash(tx))
    first, middle, last = doc["headers_hex"]
    disconnected = dict(doc, headers_hex=[first, first, last])
    # Deterministic high hash for this fixed regtest header, independently above 0x207fffff.
    invalid = bytearray.fromhex(middle)
    for n in range(256):
        invalid[-1] = n
        if inc.display_hash(invalid)[:2] > "80":
            break
    assert inc.display_hash(invalid)[:2] > "80"
    bad_pow = dict(doc, headers_hex=[first, invalid.hex(), last])
    for bad in (altered, disconnected, bad_pow, dict(doc, merkle_branch_hex=[BAD])):
        with pytest.raises(ValueError, match="verify-bitcoin-anchor"):
            _check(compact(bad), pin)
