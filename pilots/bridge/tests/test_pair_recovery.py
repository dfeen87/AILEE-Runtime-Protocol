"""49F qualification entry point. All signing and mining ends with the disposable lab."""
import json
import time

from pilots.bridge import contract as b, inclusion as inc, pair
from pilots.bridge.native import compact, sha
from pilots.bridge.tests import dual_lab as lab, regtest
from pilots.bridge.tests.test_settlement import _clock, INCLUDED, QUALIFIED
from pilots.network.tests.test_operators_48b import bins


def inventory(root):
    files = {"pair": (root / "pair/pair.cbor").read_bytes()}
    for pid in pair.PEERS:
        folder = root / pid
        path, = (folder / "store").iterdir()
        raw = inc.evidence._read(path)
        stage = inc.wire.decode_strict_cbor(raw, max_bytes=b.MAX_STAGE)
        pkg = inc.wire.parse_package(stage["package"])
        items = dict(stage=raw, manifest=stage["manifest"], clock=stage["clock"],
                     package=pkg.raw, history=pkg.bundle_raw, checkpoint=pkg.checkpoint_raw,
                     witness=pkg.witness_raw, chain=stage["chain"],
                     terminal_receipt=compact(json.loads(stage["chain"])[-1]))
        for name in ("enrollment.json", "approval.json", "a.cbor", "b.cbor"):
            items[name] = (folder / "pins" / name).read_bytes()
        files.update({pid + "/" + name: value for name, value in items.items()})
    return files


def test_selective_recovery(tmp_path, bins):
    root = tmp_path.resolve()
    binaries = regtest.reader().binaries
    approvals = lab.qualify(root, bins, binaries)
    lab.put(root / "approvals.json", compact(approvals))
    sealed = lab.cli(root, approvals, "seal")
    assert sealed == lab.cli(root, approvals, "verify")
    digests = sealed["commitments"]
    run = lab.Observation(root, approvals, sealed)
    before = inventory(root)
    initial = {k: sha(v) for k, v in before.items()}
    lab.put(root / "before.json", compact(initial))
    started = time.monotonic_ns()
    steps = []

    def check(anchors, a_status, b_status, depths, order="unresolved"):
        result = run.record(core, anchors)
        assert result["commitments"] == digests and result["pair_digest"] == sealed["pair_digest"]
        assert result["anchor_order"] == order and result["execution_order_verified"] is False
        left, right = (result["views"][pid] for pid in pair.PEERS)
        assert (left["status"], right["status"]) == (a_status, b_status)
        assert (left["confirmations"], right["confirmations"]) == depths
        assert (left["tip_hash"], left["tip_height"]) == (right["tip_hash"], right["tip_height"])
        for pid, view in result["views"].items():
            assert view["commitment"] == digests[pid] and view["stage_sha256"] == initial[pid + "/stage"]
            assert view["minimum_confirmations"] == 3 and all(view[k] is False for k in inc.NONCLAIMS)
            assert view["inclusion_verified"] is (pid in anchors)
            if pid in anchors:
                assert (view["txid"], view["anchor_block_hash"]) == anchors[pid]
            else:
                assert "txid" not in view and "anchor_block_hash" not in view
        assert before == inventory(root)
        steps.append(dict(result, elapsed_ms=(time.monotonic_ns() - started) // 1_000_000))
        print("49F", run.n, a_status, b_status, order, left["tip_height"], left["tip_hash"], flush=True)
        return result

    with regtest.isolated() as core:
        a, original = (core.anchor(digests[pid]) for pid in pair.PEERS)
        assert a[0] != original[0] and a[1] != original[1]
        both = dict(a=a, b=original)
        check(both, INCLUDED, INCLUDED, (2, 1))
        core.mine(2)
        old = check(both, QUALIFIED, QUALIFIED, (4, 3), "a_before_b")
        assert old["views"]["a"]["anchor_height"] == 102 and old["views"]["b"]["anchor_height"] == 103
        connected = _clock(core, binaries)
        core.stop()
        offline = _clock(core, binaries)
        assert connected == dict(fast_tick_index=60, completed_epochs=1, external_connected=True)
        assert offline == dict(fast_tick_index=120, completed_epochs=2, external_connected=False)
        check({}, "unavailable", "unavailable", (0, 0))
        lab.cli(root, approvals, "status", root / "02.selection", old["selection_sha256"], fail=True)
        core.start()
        if "miner" not in json.loads(core.call("listwallets")):
            core.call("loadwallet", "miner")
        core.mine(1)
        recovered = check(both, QUALIFIED, QUALIFIED, (5, 4), "a_before_b")
        core.call("invalidateblock", original[1])
        assert core.call("getbestblockhash") == a[1]
        core.address = core.wallet("getnewaddress", "", "legacy")
        for _ in range(2):
            core.call("generateblock", core.address, "[]")
        replacement = core.call("getblockhash", "103")
        assert replacement != original[1] and core.call("getblockhash", "102") == a[1]
        assert len(json.loads(core.call("getblock", replacement, "1"))["tx"]) == 1
        fork = check(dict(a=a), QUALIFIED, "orphaned", (3, 0))
        assert all(v["common_height"] == 102 for v in fork["views"].values())
        assert fork["views"]["b"]["orphaned_block_hash"] == original[1]
        lab.cli(root, approvals, "status", root / "04.selection", recovered["selection_sha256"], fail=True)
        if original[0] not in json.loads(core.call("getrawmempool")):
            prior = json.loads((root / "views/b/02.json").read_bytes())["attachment"]
            assert core.call("sendrawtransaction", prior["anchor_tx_hex"]) == original[0]
        block, = core.mine(1)
        assert block != original[1]
        new = dict(a=a, b=(original[0], block))
        check(new, QUALIFIED, INCLUDED, (4, 1))
        core.mine(2)
        final = check(new, QUALIFIED, QUALIFIED, (6, 3), "a_before_b")
        assert final["views"]["b"]["anchor_height"] == 105
        calls = 256 - core.remaining

    # New process, node and signing lab both gone. Never read a cached verdict.
    assert lab.cli(root, approvals, "status", root / "07.selection", final["selection_sha256"]) == final
    assert lab.cli(root, approvals, "verify") == sealed
    after = inventory(root)
    assert before == after
    report = dict(version="ailee-bridge-pair-lab/1", pair_digest=sealed["pair_digest"], commitments=digests,
                  before=initial, after={k: sha(v) for k, v in after.items()}, observations=steps,
                  native_clock=[connected, offline], replacement_at_103=replacement, core_cli_calls=calls)
    lab.put(root / "trajectory.json", compact(report))
