"""Paired verification across authenticated stages and separately fenced views."""
from dataclasses import replace
import json
import shutil

import pytest

from pilots.bridge import contract as b, evidence, pair, single_add, settlement as s
from pilots.bridge.native import compact, sha
from pilots.bridge.tests import dual_lab as lab, regtest
from pilots.interchange import contract as wire
from pilots.network.tests.test_operators_48b import bins

BAD = "ab" * 32


@pytest.fixture(scope="module")
def sealed(tmp_path_factory, bins):
    root = tmp_path_factory.mktemp("members").resolve()
    approvals = lab.qualify(root, bins, regtest.reader().binaries)
    report = lab.cli(root, approvals, "seal")
    assert report == lab.cli(root, approvals, "verify") == lab.cli(root, approvals, "seal")
    assert report["anchor_order"] == "unresolved"
    return root, approvals, report


def _stage(root, pid):
    path, = (root / pid / "store").iterdir()
    raw = evidence._read(path)
    return path, wire.decode_strict_cbor(raw, max_bytes=b.MAX_STAGE)


def _replace(path, data):
    path.unlink()
    lab.put(path, data)


def test_distinct_members(sealed):
    root, approvals, report = sealed
    assert approvals["a"] != approvals["b"]
    a, other = (_stage(root, pid)[1] for pid in pair.PEERS)
    assert report["commitments"] == dict(a=a["commitment"], b=other["commitment"])
    assert a["commitment"] != other["commitment"] and a["clock"] == other["clock"]
    for stage, catalog in ((a, True), (other, False)):
        pkg = wire.parse_package(stage["package"])
        assert pkg.event_count == 2 and pkg.catalog_mode is catalog
        assert [r["record"]["transition"] for r in json.loads(stage["chain"])] == list(b.TRANSITIONS)
    with pytest.raises(ValueError):
        b.parse_manifest(other["manifest"])


@pytest.mark.parametrize("case", ["missing", "duplicate", "reordered", "trust", "receipt", "witness",
                                  "commitment", "approval", "history", "partial"])
def test_member_substitution(sealed, tmp_path, case):
    original, approvals, _ = sealed
    root = shutil.copytree(original, tmp_path / "copy")
    path, doc = _stage(root, "b")
    other_path, other = _stage(root, "a")
    manifest = root / "pair/pair.cbor"
    if case == "missing":
        path.unlink()
    elif case == "duplicate":
        _replace(path, other_path.read_bytes())
    elif case == "reordered":
        data = wire.decode_strict_cbor(manifest.read_bytes(), max_bytes=b.MAX_MANIFEST)
        data["a"], data["b"] = data["b"], data["a"]
        _replace(manifest, b.encode(data))
    elif case == "trust":
        _replace(root / "b/pins/b.cbor", (root / "b/pins/a.cbor").read_bytes())
    elif case == "approval":
        approvals = dict(a=approvals["b"], b=approvals["a"])
    elif case == "partial":
        manifest.unlink()
    else:
        if case == "receipt":
            doc["chain"] = other["chain"]
        if case == "history":
            doc["package"] = other["package"]
        if case == "commitment":
            doc["commitment"] = other["commitment"]
        if case == "witness":
            old, foreign = (wire.parse_package(d["package"]) for d in (doc, other))
            assert old.witness_raw in old.raw and len(old.witness_raw) == len(foreign.witness_raw)
            doc["package"] = old.raw.replace(old.witness_raw, foreign.witness_raw)
        _replace(path, wire.encode_strict_cbor(doc, max_bytes=b.MAX_STAGE))
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    lab.cli(root, approvals, "verify", fail=True)
    assert before == {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


@pytest.mark.parametrize("field", ["challenge", "selection", "head_digest", "ancestor"])
def test_genuine_history_under_wrong_retained_scope(sealed, field):
    root, approvals, _ = sealed
    r = pair.readers(root, approvals, regtest.reader().binaries, 3)[1]
    pins = single_add.load_pins(r)
    approval = json.loads(pins.approval)
    _, doc = _stage(root, "b")
    if field == "ancestor":
        records = json.loads(doc["chain"])
        records[0] = json.loads(_stage(root, "a")[1]["chain"])[0]
        doc["chain"] = compact(records)
    else:
        approval[field] = json.loads((root / "a/pins/approval.json").read_bytes())[field]
        raw = compact(approval)
        pins = replace(pins, approval=raw, approval_sha256=sha(raw))
    with pytest.raises(ValueError):
        single_add.build(evidence.Sources(doc["clock"], doc["package"], doc["chain"]), pins, r.binaries)


@pytest.fixture(scope="module")
def observed(sealed, tmp_path_factory):
    original, approvals, report = sealed
    root = shutil.copytree(original, tmp_path_factory.mktemp("edge") / "sample")
    run = lab.Observation(root, approvals, report)
    with regtest.isolated() as core:
        a = core.anchor(report["commitments"]["a"])
        core.mine(2)
        partial = run.record(core, dict(a=a))
        assert partial["views"]["a"]["confirmations"] == 3 and partial["views"]["b"]["status"] == "absent"
        assert partial["anchor_order"] == "unresolved"
        other = core.anchor(report["commitments"]["b"])
        shallow = run.record(core, dict(a=a, b=other))
        assert shallow["anchor_order"] == "unresolved" and shallow["views"]["b"]["confirmations"] == 1
        core.mine(2)
        final = run.record(core, dict(a=a, b=other))
        assert final["anchor_order"] == "a_before_b" and not final["execution_order_verified"]
        active = json.loads((root / "03.selection").read_bytes())
        a_proof = regtest.export(core, report["commitments"]["a"], *a)
        with pytest.raises(ValueError, match="commitment_hex"):
            run.readers[1].assess(a_proof, compact(active["tip"]), active["tip_sha256"])
    return root, approvals, final


def test_exact_pair_restart(observed):
    root, approvals, report = observed
    assert lab.cli(root, approvals, "status", root / "03.selection", report["selection_sha256"]) == report
    assert pair._order(report["views"]["a"], report["views"]["a"]) == "unresolved"


@pytest.mark.parametrize("case", ["mixed", "stale", "wrong_tip", "pin", "pair", "policy", "asserted",
                                  "oversize", "duplicate", "partial"])
def test_same_view_required(observed, tmp_path, case):
    original, approvals, _ = observed
    root = shutil.copytree(original, tmp_path / "sample")
    data = json.loads((root / "03.selection").read_bytes())
    old = json.loads((root / "02.selection").read_bytes())
    if case == "mixed":
        (root / "views/b/03.json").unlink()
        data["b"] = old["b"]
    if case == "stale":
        data = old
    if case == "partial":
        (root / "views/b/03.json").unlink()
    if case == "wrong_tip":
        data.update(tip=old["tip"], tip_sha256=old["tip_sha256"])
    if case == "pair":
        data["pair_digest"] = BAD
    if case == "policy":
        data["minimum_confirmations"] = 1
    if case == "asserted":
        data["qualified"] = True
    raw = compact(data)
    if case == "duplicate":
        raw = b'{"a":"x",' + raw[1:]
    if case == "oversize":
        raw = bytes(b.MAX_MANIFEST + 1)
    selected = tmp_path / "selection"
    lab.put(selected, raw)
    lab.cli(root, approvals, "status", selected, BAD if case == "pin" else sha(raw), fail=True)
