"""Adversarial tests on a genuine two-peer lab. No mock success paths."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
import subprocess
import sys

import pytest

from pilots.bridge import contract as b, evidence as e
from pilots.bridge.native import Binaries, compact, sha
from pilots.execution_history import profile as history
from pilots.interchange import contract as wire
from pilots.network import components as op, custodian
from pilots.network.tests.test_operators_48b import bins, edge_pki, full_lab
from pilots.network.tests.test_custody_48d import _signed_bundle
from pilots.bridge.tests.lab import qualify

BAD = "df" * 32


@pytest.fixture(scope="module")
def real(tmp_path_factory, bins):
    root = tmp_path_factory.mktemp("bridge").resolve()
    binaries = Binaries(*(os.environ["BRIDGE_" + k] for k in
                          ("CLOCK", "CLOCK_SHA256", "VERIFY", "VERIFY_SHA256")))
    source = full_lab.__wrapped__(root, bins, edge_pki.__wrapped__(root))
    sources, pins, lab = qualify(root, source, binaries)
    before = [lab.row(pid) for pid in ("a", "b")]
    raw = e.build(sources, pins, binaries)
    yield sources, pins, binaries, raw, lab
    assert before == [lab.row(pid) for pid in ("a", "b")]
    assert before[1]["count"] == 0
    assert lab.custodian.verify_chain(run_id=lab.run_id, peer_id="a")["head_record_digest"] == (
        json.loads(pins.approval)["head_digest"])


def _approval(pins, **change):
    raw = compact({**json.loads(pins.approval), **change})
    return replace(pins, approval=raw, approval_sha256=sha(raw))


def _refuse(store, sources, pins, binaries, match=None):
    with pytest.raises(ValueError, match=match):
        e.stage(store, sources, pins, binaries)
    assert not list(store.iterdir())


def _layout(root, sources, pins, binaries):
    store, approved, inputs = root / "store", root / "approved", root / "inputs"
    for folder in (store, approved, inputs):
        folder.mkdir(mode=0o700)
    for name, raw in (("approval.json", pins.approval), ("enrollment.json", pins.enrollment),
                      ("b.cbor", pins.trust_b), ("a.cbor", pins.trust_a)):
        op.atomic_write_new_mode(approved / name, raw)
    for name, raw in (("receipts.json", sources.chain), ("package.cbor", sources.package),
                      ("clock.json", sources.clock)):
        op.atomic_write_new_mode(inputs / name, raw)
    args = ["--pins", str(approved), "--store", str(store), "--approval-sha256", pins.approval_sha256,
            "--clock", binaries.clock, "--clock-sha256", binaries.clock_sha256,
            "--verifier", binaries.verifier, "--verifier-sha256", binaries.verifier_sha256]
    return ["stage", "--sources", str(inputs), *args], ["verify", *args]


def _cli(args, rc=0):
    result = subprocess.run([sys.executable, "-B", "-m", "pilots.bridge", *args],
                            capture_output=True, timeout=90)
    assert result.returncode == rc, result.stderr
    assert not (result.stdout if rc else result.stderr)
    report = json.loads(result.stderr if rc else result.stdout)
    for name in ("operational_authority", "local_execution_authorized", "signing_authorized"):
        assert report[name] is False
    return report


def test_real_cli_reexport_restart_and_missing_file(real, tmp_path):
    sources, pins, binaries, raw, lab = real
    stage, verify = _layout(tmp_path, sources, pins, binaries)
    first = _cli(stage)
    assert _cli(verify) == first == e.verify(raw, pins, binaries)
    assert first["settlement"] == "absent" and first["bitcoin_finality_verified"] is False
    assert first["manifest"]["accepted"]["decision_sha256"] == lab.row()["decision"]
    print("BRIDGE_49 " + compact(first).decode())
    source = tmp_path / "inputs"
    for file in (source / "clock.json", source / "receipts.json"):
        doc = json.loads(file.read_bytes())
        if type(doc) is dict:
            doc = dict(reversed(doc.items()))
        file.write_text(json.dumps(doc, indent=3) + "\n")
    assert _cli(stage) == first
    path, = (tmp_path / "store").iterdir()
    assert path.read_bytes() == raw
    (source / "clock.json").unlink()
    assert _cli(stage, 1)["error"] == "ERR_BRIDGE_REFUSED"
    assert _cli(verify) == first and path.read_bytes() == raw


@pytest.mark.parametrize("point", ["before", "after"])
def test_abrupt_process_exit_and_exact_retry(real, tmp_path, point):
    sources, pins, binaries, raw, _ = real
    stage, verify = _layout(tmp_path, sources, pins, binaries)
    # Exit from the real atomic writer just before link or after directory fsync.
    script = """
import os, sys, runpy
point = sys.argv.pop(1)
link, sync = os.link, os.fsync
def cut_link(src, dst, **kw):
    if str(dst).endswith("-a-e1.cbor"):
        os._exit(79)
    return link(src, dst, **kw)
def cut_sync(fd):
    sync(fd)
    directory = sys.argv[sys.argv.index("--store")+1]
    if os.path.samestat(os.fstat(fd), os.stat(directory)):
        os._exit(79)
if point == "before":
    os.link = cut_link
else:
    os.fsync = cut_sync
runpy.run_module("pilots.bridge", run_name="__main__")
"""
    proc = subprocess.run([sys.executable, "-B", "-c", script, point, *stage], timeout=90)
    assert proc.returncode == 79
    store = tmp_path / "store"
    visible = list(store.glob("*-a-e1.cbor"))
    assert len(visible) == int(point == "after")
    if visible:
        assert visible[0].read_bytes() == raw
    else:
        _cli(verify, 1)
    assert _cli(stage) == _cli(verify)
    assert next(store.glob("*-a-e1.cbor")).read_bytes() == raw


def test_create_race_and_conflict(real, tmp_path):
    sources, pins, binaries, raw, _ = real
    with ThreadPoolExecutor(max_workers=2) as pool:
        paths = list(pool.map(lambda _: e.stage(tmp_path, sources, pins, binaries), range(2)))
    assert paths[0] == paths[1] and paths[0].read_bytes() == raw
    conflict = tmp_path / "conflict"
    conflict.mkdir(mode=0o700)
    path = conflict / paths[0].name
    op.atomic_write_new_mode(path, b"another publication", 0o400)
    with pytest.raises(ValueError, match="conflicting"):
        e.stage(conflict, sources, pins, binaries)
    assert path.read_bytes() == b"another publication"


@pytest.mark.parametrize("field", ["local_epoch_id", "fast_tick_index", "local_state_root",
                                    "last_local_anchor_commitment", "checkpoint", "journal", "settlement"])
def test_clock_substitution(real, tmp_path, field):
    sources, pins, binaries, _, _ = real
    clock = json.loads(sources.clock)
    if field == "journal":
        clock["journal_tail"][0]["block_hash"] = BAD
    elif field == "checkpoint":
        clock["checkpoints"][0]["checkpoint_id"] = "ckpt-2-e1"
    elif field == "settlement":
        clock["checkpoints"][0]["on_chain_settled"] = True
    else:
        clock[field] = 2 if type(clock[field]) is int else "0x" + BAD
    _refuse(tmp_path, replace(sources, clock=compact(clock)), pins, binaries, "heartbeat replay")


def test_wrong_pins_and_replayed_association(real, tmp_path):
    sources, pins, binaries, _, _ = real
    for other in (replace(pins, approval_sha256=BAD), replace(pins, trust_a=pins.trust_b),
                  _approval(pins, head_seq=7), _approval(pins, head_digest=BAD),
                  _approval(pins, selection=BAD), _approval(pins, challenge=BAD),
                  _approval(pins, enrollment_sha256=BAD), _approval(pins, verified=True)):
        _refuse(tmp_path, sources, other, binaries)
    for field in ("history_ids", "trust_sha256s", "witness_keys", "retained_digest",
                  "custodian_pub_hex", "witness_role"):
        pin = json.loads(pins.enrollment)
        if field == "retained_digest":
            pin["initial_receipts"]["a"]["record_digest"] = BAD
        elif field == "custodian_pub_hex":
            pin[field] = BAD
        elif field == "witness_role":
            pin["witness_keys"]["a"] = pin["custodian_pub_hex"]
        else:
            pin[field]["a"] = pin[field]["b"]
        raw = compact(pin)
        other = _approval(replace(pins, enrollment=raw), enrollment_sha256=sha(raw))
        _refuse(tmp_path, sources, other, binaries)
    for wrong in (replace(binaries, verifier_sha256=BAD), replace(binaries, clock_sha256=BAD)):
        _refuse(tmp_path, sources, pins, wrong)


def test_omissions_limits_duplicates_and_noncanonical(real, tmp_path):
    sources, pins, binaries, raw, _ = real
    for name, limit in (("chain", b.MAX_CHAIN), ("clock", b.MAX_CLOCK),
                        ("package", wire.MAX_PACKAGE_BYTES_NO_ANCHOR)):
        for value in (b"", bytes(limit + 1)):
            _refuse(tmp_path, replace(sources, **{name: value}), pins, binaries)
    for bad in (b"not-json", b'{"n":1.2}', b'{"n":NaN}', b'{"n":-0}', b'{"a":' * 17 + b"0" + b"}" * 17,
                b'{"mode":"SIMULATED",' + sources.clock[1:]):
        _refuse(tmp_path, replace(sources, clock=bad), pins, binaries)
    chain = json.loads(sources.chain)
    for bad in (compact(chain[:-1]), compact(chain + chain), compact(chain[::-1]),
                sources.chain.replace(b'"seq":1', b'"seq":1,"seq":1', 1)):
        _refuse(tmp_path, replace(sources, chain=bad), pins, binaries)
    for invalid in (raw[:-1], raw + b"x", bytes(b.MAX_STAGE + 1), b"\xa2\x61x\x01\x61x\x02"):
        with pytest.raises(ValueError):
            e.verify(invalid, pins, binaries)


def test_package_checkpoint_signature_and_signed_output(real, tmp_path):
    sources, pins, binaries, _, lab = real
    original = wire.decode_strict_cbor(sources.package, max_bytes=wire.MAX_PACKAGE_BYTES_NO_ANCHOR)
    for key in ("witness", "bundle", "checkpoint"):
        raw = original[key]
        for value in (None, raw[:-1] + bytes([raw[-1] ^ 1])):
            pkg = wire.encode_strict_cbor(dict(original, **{key: value}), max_bytes=wire.MAX_PACKAGE_BYTES_NO_ANCHOR)
            _refuse(tmp_path, replace(sources, package=pkg), pins, binaries)
    # Existing disposable negative-vector helper only. No production key access.
    grants = history.canonical(original["bundle"])["events"]
    opened, closed = [int(event["grant"]["request"]["nonce"], 16) for event in grants]
    jobs = [("add", 17, 25, opened), ("mul", 2, 3, closed)]
    for pid, calls, opts, refusal in (
        ("b", [("add", 17, 25, 1)], {}, "HISTORY_MISMATCH"),
        ("a", [("add", 17, 25, opened ^ 1), jobs[1]], {}, "opening nonce"),
        ("a", [jobs[0], ("mul", 2, 3, closed ^ 1)], {}, "closing nonce"),
        ("a", [jobs[0], ("mul", 2, 7, closed)], {}, "workload"),
        ("a", jobs + [("add", 1, 2, 7)], {}, "package profile"),
        ("a", jobs, dict(false=2), "verify-history-interchange"),
        ("a", jobs, dict(wrong=True), "verify-history-interchange"),
    ):
        _, _, other = _signed_bundle(lab.source, pid, calls, **opts)
        _refuse(tmp_path, replace(sources, package=other), pins, binaries, refusal)


@pytest.mark.parametrize("change", ["package", "witness_ahead", "decision", "wrong_transition", "checkpoint"])
def test_even_authentic_divergent_extension_fails(real, tmp_path, change):
    sources, pins, binaries, _, lab = real
    receipts = json.loads(sources.chain)
    record = receipts[-1]["record"]
    if change == "witness_ahead":
        record["new_witness_head"].update(count=3, head=BAD)
    elif change == "wrong_transition":
        record["transition"] = "state_sync"
    elif change == "checkpoint":
        record["new_accepted_head"]["checkpoint_digest"] = BAD
    else:
        field = change + "_sha256"
        record["new_accepted_head"][field] = record[field] = BAD
    # Test-only equivocation by C in the disposable lab, never a bridge capability.
    key = lab.custodian._load_key(lab.pin.custodian_pub_hex)
    digest = custodian._record_digest(record)
    body = dict(version=custodian.RECEIPT_VERSION, record=record, record_digest=digest)
    receipts[-1] = dict(body, signature=custodian._sign_ed(key, custodian._RECEIPT_DOMAIN, body))
    custodian.verify_receipt(receipts[-1], expected_pub_hex=lab.pin.custodian_pub_hex)
    divergent = replace(sources, chain=compact(receipts))
    _refuse(tmp_path, divergent, pins, binaries, "verify-custody-chain")
    # Even a separately pinned valid chain cannot substitute another application target.
    alternate = _approval(pins, head_digest=digest)
    _refuse(tmp_path, divergent, alternate, binaries, "custody heads|invalid transition")


def test_self_consistent_rehashed_manifest_is_no_verdict(real):
    _, pins, binaries, raw, _ = real
    obj = wire.decode_strict_cbor(raw, max_bytes=b.MAX_STAGE)
    doc = b.parse_manifest(obj["manifest"])
    doc["heartbeat"]["state_root"] = BAD
    obj["manifest"] = b.manifest_bytes(doc)
    obj["commitment"] = b.commitment(obj["manifest"])
    with pytest.raises(ValueError, match="stage disagreement"):
        e.verify(wire.encode_strict_cbor(obj, max_bytes=b.MAX_STAGE), pins, binaries)


def test_tampered_chain_signature_and_stale_operator_verifier(real, tmp_path):
    sources, pins, binaries, _, lab = real
    receipts = json.loads(sources.chain)
    receipts[1]["signature"] = BAD * 2
    _refuse(tmp_path, replace(sources, chain=compact(receipts)), pins, binaries, "verify-custody-chain")
    old = lab.source["bins"]
    live = replace(binaries, verifier=old["verifier_bin"], verifier_sha256=old["verifier_sha256"])
    _refuse(tmp_path, sources, pins, live, "offline version")


def test_symlink_and_hardlink_sources_and_stage_are_refused(real, tmp_path):
    sources, pins, binaries, _, _ = real
    stage, verify = _layout(tmp_path, sources, pins, binaries)
    _cli(stage)
    store = tmp_path / "store"
    path, = store.iterdir()
    package = tmp_path / "inputs/package.cbor"
    copy = tmp_path / "original.cbor"
    package.rename(copy)
    package.symlink_to(copy)
    _cli(stage, 1)
    alias = tmp_path / "alias"
    os.link(path, alias)
    _cli(verify, 1)
    assert alias.read_bytes() == path.read_bytes()
