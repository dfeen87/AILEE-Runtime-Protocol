"""49D. Real Core, offline native replay, process recovery and adversarial transitions."""
from dataclasses import replace
import json
import shutil
import subprocess
import sys
import time

import pytest

from pilots.bridge import inclusion as inc, settlement as s
from pilots.bridge.native import compact, sha
from pilots.bridge.tests import regtest as lab
from pilots.network import components as op

INCLUDED = "regtest_included"
QUALIFIED = "regtest_confirmation_qualified"
BAD = "ab" * 32


def _put(path, raw):
    op.atomic_write_new_mode(path, raw, 0o400)


def _snapshot(r):
    raw = {str(f.relative_to(r.bridge)): f.read_bytes()
           for name in ("store", "pins", "sources") for f in (r.bridge / name).iterdir()}
    stage, = (data for name, data in raw.items() if name.startswith("store/"))
    env = inc.wire.decode_strict_cbor(stage, max_bytes=inc.b.MAX_STAGE)
    pkg = inc.wire.parse_package(env["package"])
    assert env["package"] == raw["sources/package.cbor"] and env["chain"] == raw["sources/receipts.json"]
    raw.update(stage=stage, checkpoint=pkg.checkpoint_raw, history=pkg.bundle_raw,
               witness=pkg.witness_raw, terminal_receipt=compact(json.loads(env["chain"])[-1]))
    return raw


def _observe(core):
    """Verifier-side sample before export. No transaction or exporter arguments."""
    try:
        raw = lab.select_tip(core)
        tip = json.loads(raw)
        headers = []
        block = tip["hash"]
        for _ in range(min(s.WINDOW, tip["height"])):
            header = core.call("getblockheader", block, "false")
            headers.append(header)
            block = bytes.fromhex(header)[4:36][::-1].hex()
        assert lab.select_tip(core) == raw
        return dict(tip=tip, tip_sha256=sha(raw), recent_headers=headers)
    except RuntimeError:
        # No inference of a fork or a tip from failure to query the isolated node.
        return dict(tip=None, tip_sha256=None, recent_headers=[])


def _clock(core, binaries):
    with op.executable_snapshot(binaries.clock, binaries.clock_sha256, kind="verifier") as (cmd, _):
        rc, out, err = op.run_scrubbed(
            [*cmd, "--mode", "REGTEST_OBSERVATION", "--rpc-url", f"http://127.0.0.1:{core.port}",
             "--cookie-file", str(core.cookie), "--fast-ticks", "60", "--required-confs", "3",
             "--state-dir", str(core.root / "clock")], cwd=core.root, env={"PATH": ""}, timeout_s=20)
    assert rc == 0 and not err
    doc = json.loads(out)
    assert all(cp["on_chain_settled"] is False for cp in doc["checkpoints"])
    return {key: doc[key] for key in ("fast_tick_index", "external_connected", "completed_epochs")}


def _args(root, journal, n, pin, record):
    args = ["record" if record else "status", *lab.reader_args(lab.reader()),
            "--journal", str(journal), "--selection-sha256", pin]
    if record:
        args.extend(["--observation", str(root / f"{n:02}.obs")])
        path = root / f"{n:02}.proof"
        if path.exists():
            args.extend(["--attachment", str(path)])
    return args


def _cli(args, fail=False):
    ret = subprocess.run([sys.executable, "-B", "-m", "pilots.bridge.settlement", *args],
                         timeout=90, capture_output=True)
    if fail:
        assert ret.returncode == 1 and not ret.stdout
        error = json.loads(ret.stderr)
        assert error["error"] == "ERR_BRIDGE_REGTEST_REFUSED"
        assert all(error[k] is False for k in inc.NONCLAIMS)
        return
    assert ret.returncode == 0 and not ret.stderr, ret.stderr
    return json.loads(ret.stdout)


@pytest.fixture(scope="module")
def path_run(tmp_path_factory):
    root = tmp_path_factory.mktemp("trajectory")
    journal = root / "journal"
    journal.mkdir(mode=0o700)
    r = lab.reader()
    digest, stage = r.verify_bridge()
    before = _snapshot(r)
    hashes = {k: sha(v) for k, v in before.items()}
    assert stage == hashes["stage"]
    _put(root / "before.json", compact(hashes))
    views = []
    start = time.monotonic_ns()

    def sample(expected, depth=0, anchor=None):
        # Select active ancestry with no dependency on the candidate proof.
        active = _observe(core)
        proof = lab.export(core, digest, *anchor) if anchor else None
        n = len(views) + 1
        obs = compact(dict(version=s.OBSERVATION, network="regtest", commitment=digest, stage_sha256=stage,
                           minimum_confirmations=r.minimum, generation=n, **active,
                           previous=views[-1]["selection_sha256"] if views else s.START,
                           attachment_sha256=sha(proof) if proof else None))
        pin = sha(obs)
        _put(root / f"{n:02}.obs", obs)
        if proof:
            _put(root / f"{n:02}.proof", proof)
        _put(root / f"{n:02}.pin", pin.encode())
        args = _args(root, journal, n, pin, True)
        if expected == "bounded_refusal":
            _cli(args, fail=True)
            _cli(_args(root, journal, n, pin, False), fail=True)
            assert not (journal / f"{n:02}.json").exists()
            with pytest.raises(ValueError, match="no bounded common ancestor"):
                s.reconcile(r, journal, pin, obs)
            return active["tip"]["height"]
        view = _cli(args)
        assert (view["status"], view["confirmations"]) == (expected, depth)
        assert (view["generation"], view["selection_sha256"]) == (n, pin)
        assert (view["commitment"], view["stage_sha256"]) == (digest, stage)
        assert view["inclusion_verified"] is bool(anchor)
        assert all(view[k] is False for k in inc.NONCLAIMS)
        if anchor:
            assert (view["txid"], view["anchor_block_hash"]) == anchor
        else:
            assert "txid" not in view and "anchor_block_hash" not in view
        if active["tip"]:
            assert view["tip_hash"] == active["tip"]["hash"]
        else:
            assert view["tip_hash"] is None
        assert _snapshot(r) == before
        _put(root / f"{n:02}.result", compact(view))
        views.append(dict(view, elapsed_ms=(time.monotonic_ns() - start) // 1_000_000))
        print("49D", n, expected, depth, view["tip_hash"], flush=True)

    with lab.isolated() as core:
        sample("absent")
        original = core.anchor(digest)
        tx, block = original
        sample(INCLUDED, 1, original)
        core.mine(2)
        sample(QUALIFIED, 3, original)
        connected = _clock(core, r.binaries)
        core.stop()
        offline = _clock(core, r.binaries)
        assert connected == dict(external_connected=True, fast_tick_index=60, completed_epochs=1)
        assert offline == dict(external_connected=False, fast_tick_index=120, completed_epochs=2)
        sample("unavailable")
        core.start()
        if "miner" not in json.loads(core.call("listwallets")):
            core.call("loadwallet", "miner")
        core.mine(1)
        sample(QUALIFIED, 4, original)
        # An active anchor can lose depth without being orphaned.
        core.call("invalidateblock", views[2]["tip_hash"])
        sample(INCLUDED, 2, original)
        core.address = core.wallet("getnewaddress", "", "legacy")
        core.mine(2)
        sample(QUALIFIED, 4, original)
        # Invalidate the actual commitment block. Exclude the returned transaction
        # explicitly while building a replacement chain through the old height.
        core.call("invalidateblock", block)
        core.address = core.wallet("getnewaddress", "", "legacy")
        for _ in range(3):
            core.call("generateblock", core.address, "[]")
        replaced = core.call("getblockhash", "102")
        assert replaced != block
        assert len(json.loads(core.call("getblock", replaced, "1"))["tx"]) == 1
        sample("orphaned")
        assert views[-1]["orphaned_block_hash"] == block and views[-1]["common_height"] == 101
        if tx not in json.loads(core.call("getrawmempool")):
            raw = json.loads((root / "02.proof").read_bytes())["anchor_tx_hex"]
            assert core.call("sendrawtransaction", raw) == tx
        new_block, = core.mine(1)
        assert new_block != block
        sample(INCLUDED, 1, (tx, new_block))
        core.mine(2)
        sample(QUALIFIED, 3, (tx, new_block))
        latest = views[-1]["selection_sha256"]
        result = json.loads((root / "10.result").read_bytes())
        assert _cli(_args(root, journal, 10, latest, False)) == result
        assert _cli(_args(root, journal, 10, latest, True)) == result
        # Separate negative branch of the lab, never promote a new current pin
        # on the terminal journal after the positive experiment.
        trial = root / "deep"
        shutil.copytree(journal, trial)
        journal = trial
        core.mine(s.WINDOW + 1)
        refused_height = sample("bounded_refusal")
        assert refused_height == views[-1]["tip_height"] + s.WINDOW + 1
        calls = 256 - core.remaining

    assert r.verify_bridge() == (digest, stage)
    after = _snapshot(r)
    assert after == before
    report = dict(commitment=digest, before=hashes, after={k: sha(v) for k, v in after.items()},
                  observations=views, native_clock=[connected, offline], replacement_at_102=replaced,
                  lab_rpc_calls=calls, bounded_refusal_height=refused_height)
    _put(root / "trajectory.json", compact(report))
    yield root
    assert _snapshot(r) == before


def test_reorganization_and_requalification(path_run):
    report = json.loads((path_run / "trajectory.json").read_bytes())
    assert report["before"] == report["after"]
    assert report["observations"][-1]["status"] == QUALIFIED


def _prefix(root, directory, count):
    journal = directory / "journal"
    journal.mkdir(mode=0o700)
    for n in range(1, count + 1):
        name = f"{n:02}.json"
        _put(journal / name, (root / "journal" / name).read_bytes())
    return journal


def _pin(root, n):
    return (root / f"{n:02}.pin").read_text()


def _obs(root, n):
    return json.loads((root / f"{n:02}.obs").read_bytes())


def _contents(journal):
    return {f.name: f.read_bytes() for f in journal.iterdir()}


def _refuse(journal, obs, proof, reason, r=None, pin=None):
    raw = compact(obs)
    before = _contents(journal)
    with pytest.raises(ValueError, match=reason):
        s.reconcile(r or lab.reader(), journal, pin or sha(raw), raw, proof)
    assert _contents(journal) == before


def test_stale_authorization_and_rollback(path_run, tmp_path):
    root = path_run
    journal = _prefix(root, tmp_path, 3)
    before = _contents(journal)
    for n, pin, record in ((2, 2, True), (2, 3, True), (3, 2, False), (3, 4, False), (5, 5, True)):
        _cli(_args(root, journal, n, _pin(root, pin), record), fail=True)
    assert _contents(journal) == before
    # A valid proof remains independently checkable as a historical observation.
    old = _obs(root, 3)
    proof = (root / "03.proof").read_bytes()
    assert lab.reader().assess(proof, compact(old["tip"]), old["tip_sha256"])["status"] == QUALIFIED
    _cli(_args(root, root / "journal", 3, _pin(root, 3), False), fail=True)
    _refuse(journal, dict(old, generation=4, previous=_pin(root, 3)), proof, "reused tip")


def test_replay_across_fork_and_skipped_orphan(path_run, tmp_path):
    root = path_run
    journal = _prefix(root, tmp_path, 7)
    fresh = dict(_obs(root, 9), generation=8, previous=_pin(root, 7))
    _refuse(journal, fresh, (root / "09.proof").read_bytes(), "record orphaning")
    _cli(_args(root, journal, 8, _pin(root, 8), True))
    # The old proof is genuine, with a different active ancestry.
    old = (root / "03.proof").read_bytes()
    _refuse(journal, dict(_obs(root, 9), attachment_sha256=sha(old)), old, "anchor_height|tip mismatch")
    old_same_height = (root / "07.proof").read_bytes()
    _refuse(journal, dict(_obs(root, 9), attachment_sha256=sha(old_same_height)), old_same_height,
            "tip mismatch")
    _refuse(journal, dict(_obs(root, 7), generation=9, previous=_pin(root, 8)), old_same_height, "reused tip")


def test_unseen_tip_on_retired_branch(path_run, tmp_path):
    root = path_run
    journal = _prefix(root, tmp_path, 3)
    # Skip the outage and extension so the 105 tip was never selected here.
    switch = compact(dict(_obs(root, 8), generation=4, previous=_pin(root, 3)))
    assert s.reconcile(lab.reader(), journal, sha(switch), switch)["status"] == "orphaned"
    _refuse(journal, dict(_obs(root, 5), generation=5, previous=sha(switch)),
            (root / "05.proof").read_bytes(), "detached branch")


def test_missing_proof_unknown_and_unavailable_are_distinct(path_run, tmp_path):
    root = path_run
    journal = _prefix(root, tmp_path, 2)
    obs = _obs(root, 3)
    _refuse(journal, obs, None, "attachment_sha256")
    no_proof = compact(dict(obs, attachment_sha256=None))
    result = s.reconcile(lab.reader(), journal, sha(no_proof), no_proof)
    assert result["status"] == "unknown" and result["confirmations"] == 0
    assert not result["inclusion_verified"] and "orphaned_block_hash" not in result
    no_node = compact(dict(_obs(root, 4), previous=sha(no_proof)))
    result = s.reconcile(lab.reader(), journal, sha(no_node), no_node)
    assert result["status"] == "unavailable" and result["tip_hash"] is None
    # Retain lineage across uncertainty. The next positive conflict still refers to the original anchor.
    change = compact(dict(_obs(root, 8), generation=5, previous=sha(no_node)))
    result = s.reconcile(lab.reader(), journal, sha(change), change)
    assert result["status"] == "orphaned" and result["orphaned_height"] == 102


@pytest.mark.parametrize("edit,reason", [
    (dict(generation=True), "generation"), (dict(previous=BAD), "previous"),
    (dict(minimum_confirmations=1), "minimum_confirmations"), (dict(network="main"), "network"),
    (dict(confirmed=True), "fields"), (dict(commitment=BAD), "commitment"),
    (dict(stage_sha256=BAD), "stage_sha256"), (dict(tip_sha256=BAD), "tip pin"),
    (dict(recent_headers=[]), "ancestry window"), (dict(recent_headers=["00" * 80] * 9), "ancestry window"),
    (dict(recent_headers=["00" * 80] * 8), "ancestry link"), (dict(tip=None), "tip_sha256"),
    (dict(attachment_sha256=BAD), "attachment_sha256"),
])
def test_transition_bindings(path_run, tmp_path, edit, reason):
    root = path_run
    journal = _prefix(root, tmp_path, 1)
    _refuse(journal, dict(_obs(root, 2), **edit), (root / "02.proof").read_bytes(), reason)


def test_forged_or_missing_source_and_downgrade(path_run, tmp_path):
    root = path_run
    journal = _prefix(root, tmp_path, 1)
    obs = _obs(root, 2)
    proof = (root / "02.proof").read_bytes()
    r = lab.reader()
    _refuse(journal, obs, proof, "selection pin", pin=BAD)
    _refuse(journal, obs, proof, "policy", r=replace(r, minimum=2))
    _refuse(journal, obs, proof, "minimum_confirmations", r=replace(r, minimum=4))
    _refuse(journal, obs, proof, "minimum exceeds window", r=replace(r, minimum=9))
    _refuse(journal, obs, proof, "approval pin", r=replace(r, approval_sha256=BAD))
    forged = compact(dict(json.loads(proof), merkle_branch_hex=[BAD]))
    _refuse(journal, dict(obs, attachment_sha256=sha(forged)), forged, "verify-bitcoin-anchor")
    # Mutate only an isolated copy. Even with a newly bound stage digest, replay must fail.
    replica = tmp_path / "copy"
    shutil.copytree(r.bridge, replica)
    f, = (replica / "store").iterdir()
    document = inc.wire.decode_strict_cbor(f.read_bytes(), max_bytes=inc.b.MAX_STAGE)
    document["package"] = document["package"][:-1]
    raw = inc.wire.encode_strict_cbor(document, max_bytes=inc.b.MAX_STAGE)
    f.unlink()
    _put(f, raw)
    _refuse(journal, dict(obs, stage_sha256=sha(raw)), proof, ".+", r=replace(r, bridge=replica))
    f.unlink()
    _refuse(journal, obs, proof, "ERR_OP_STATE_MISSING", r=replace(r, bridge=replica))


@pytest.mark.parametrize("damage", ["gap", "truncated", "duplicate", "altered", "extra", "linked", "oversize"])
def test_damaged_storage_restart(path_run, tmp_path, damage):
    root = path_run
    journal = _prefix(root, tmp_path, 3)
    target = journal / "02.json"
    raw = target.read_bytes()
    target.unlink()
    if damage == "linked":
        target.symlink_to(root / "journal" / "02.json")
    elif damage != "gap":
        doc = json.loads(raw)
        doc["observation"]["attachment_sha256"] = BAD
        _put(target, dict(truncated=raw[:-1], duplicate=b'{"version":"x",' + raw[1:],
                          altered=compact(doc), extra=compact(dict(json.loads(raw), status=QUALIFIED)),
                          oversize=bytes(s.MAX_ENTRY + 1))[damage])
    before = _contents(journal)
    _cli(_args(root, journal, 3, _pin(root, 3), False), fail=True)
    assert _contents(journal) == before


def test_exact_duplicate_and_competing_write(path_run, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    root = path_run
    journal = _prefix(root, tmp_path, 1)
    args = _args(root, journal, 2, _pin(root, 2), True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(_cli, [args, args])
    assert first == second == json.loads((root / "02.result").read_bytes())
    assert len(_contents(journal)) == 2
    _refuse(journal, dict(_obs(root, 2), attachment_sha256=None), None, "generation")
    assert (journal / "02.json").read_bytes() == (root / "journal" / "02.json").read_bytes()


@pytest.mark.parametrize("point", ["before", "linked", "after"])
def test_publication_interruption_and_restart(path_run, tmp_path, point):
    root = path_run
    journal = _prefix(root, tmp_path, 2)
    pin = _pin(root, 3)
    record = _args(root, journal, 3, pin, True)
    status = _args(root, journal, 3, pin, False)
    script = """
import os, sys, runpy
point = sys.argv.pop(1)
link, sync = os.link, os.fsync
def cut_link(src, dst, **kw):
    if str(dst).endswith("/03.json"):
        if point == "linked":
            link(src, dst, **kw)
        os._exit(79)
    return link(src, dst, **kw)
def cut_sync(fd):
    sync(fd)
    if os.path.samestat(os.fstat(fd), os.stat(sys.argv[sys.argv.index("--journal")+1])):
        os._exit(79)
if point == "after":
    os.fsync = cut_sync
else:
    os.link = cut_link
runpy.run_module("pilots.bridge.settlement", run_name="__main__")
"""
    ret = subprocess.run([sys.executable, "-B", "-c", script, point, *record],
                         capture_output=True, timeout=90)
    assert ret.returncode == 79 and not ret.stdout
    assert (journal / "03.json").exists() == (point != "before")
    if point == "linked":
        # Crash leaves two names. Quarantine instead of relaxing hard-link checks.
        _cli(status, fail=True)
        _cli(record, fail=True)
        return
    if point == "before":
        _cli(status, fail=True)
    assert _cli(record) == _cli(status) == json.loads((root / "03.result").read_bytes())
    assert (journal / "03.json").read_bytes() == (root / "journal" / "03.json").read_bytes()


def test_expended_directory_budget_is_refused_before_publish(tmp_path):
    # Exhaust the scan budget with legal names left by pre-link interruptions.
    # Publishing another file here would make the next restart unreadable.
    r = lab.reader()
    digest, stage = r.verify_bridge()
    obs = dict(version=s.OBSERVATION, network="regtest", commitment=digest, stage_sha256=stage,
               generation=1, previous=s.START, minimum_confirmations=3, tip=None,
               tip_sha256=None, recent_headers=[], attachment_sha256=None)
    for n in range(s.MAX_ENTRIES + 4):
        _put(tmp_path / f".01.json.tmp-{n:016x}", b"unpublished")
    _refuse(tmp_path, obs, None, "directory limit")
