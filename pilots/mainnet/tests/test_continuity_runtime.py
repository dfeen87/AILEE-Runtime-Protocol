"""V50G executable native runtime contract, run against the actual CLI.
A cumulative root commits to local checkpoints, not a Bitcoin settlement.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

SCOPE="49"*32
OTHER="50"*32


@pytest.fixture(scope="module")
def clock():
    path=os.environ.get("V50_CONTINUITY_CLOCK")
    if not path:
        pytest.fail("qualify the actual native ailee_dual_clock with V50_CONTINUITY_CLOCK")
    return path


def run(clock,*args,ok=True):
    result=subprocess.run([clock,*map(str,args)],env={"PATH":""},timeout=30,capture_output=True)
    assert (result.returncode==0)==ok,result.stderr.decode()
    if ok:
        assert not result.stderr
        return json.loads(result.stdout)
    assert not result.stdout


def sha(*parts):
    return hashlib.sha256(b"\0".join(str(x).encode("ascii") for x in parts)).hexdigest()


def recompute(doc):
    r=sha("ailee-runtime-continuity-1/genesis",SCOPE,doc["mode"])
    committed=[c for c in doc["checkpoints"] if c["state"]=="LOCALLY_COMMITTED"]
    for i,c in enumerate(committed,1):
        leaf=sha("ailee-runtime-continuity-1/checkpoint",SCOPE,i,c["fast_tick_index"],c["local_epoch_id"],
                 c["checkpoint_id"],c["local_state_root"].removeprefix("0x"),c["local_anchor_commitment"].removeprefix("0x"))
        r=sha("ailee-runtime-continuity-1/link",r,leaf)
    return r,len(committed)


def test_legacy_summary_unchanged(clock):
    doc=run(clock,"--mode","SIMULATED","--fast-ticks",50,"--required-confs",2)
    raw=json.dumps(doc,sort_keys=True,separators=(",",":")).encode()
    assert hashlib.sha256(raw).hexdigest()=="8657297f58d469a59a79bd92b2e3ee68f96e9a69376b1ee311f61fce4e62546d"
    assert "continuity" not in doc


def test_many_offline_epochs_coalesce_to_one_selected_root_and_restart(clock,tmp_path):
    state=tmp_path/"runtime"
    first=run(clock,"--mode","SIMULATED","--continuity-scope",SCOPE,
              "--simulate-external-outage","--fast-ticks",6000,"--select-continuity-tip","--state-dir",state)
    c=first["continuity"]
    assert first["fast_tick_index"]==6000 and first["completed_epochs"]>=100
    assert not first["external_connected"] and c["selected"] is None and c["selection_status"]=="hold_unavailable"
    assert (c["root"],c["checkpoint_count"])==recompute(first)
    assert c["per_checkpoint_anchor_scan_enabled"] is False and c["settlement_verified"] is False
    old_pin=first["continuity_snapshot_pin"]
    # Reconnect, retaining all offline evidence but selecting only latest root.
    second=run(clock,"--mode","SIMULATED","--continuity-scope",SCOPE,"--continuity-state-pin",old_pin,
               "--fast-ticks",100,"--select-continuity-tip","--state-dir",state)
    d=second["continuity"]; selected=d["selected"]
    assert second["external_connected"] and second["fast_tick_index"]==6100
    assert (d["root"],d["checkpoint_count"])==recompute(second)
    assert selected["root"]==d["root"] and selected["checkpoint_count"]==d["checkpoint_count"]
    assert d["selection_status"]=="selected" and d["pending_after_selection"]==0
    assert selected["selection_id"]==sha("ailee-runtime-continuity-1/selection",SCOPE,selected["root"],
                                           selected["checkpoint_count"],selected["external_tip_height"],selected["external_tip_hash"])
    assert len([cp for cp in second["checkpoints"] if cp["state"]=="LOCALLY_COMMITTED"])==d["checkpoint_count"]
    assert all(not cp["on_chain_settled"] for cp in second["checkpoints"])
    # New local epochs accumulate behind the fixed, persisted selection.
    third=run(clock,"--mode","SIMULATED","--continuity-scope",SCOPE,"--continuity-state-pin",second["continuity_snapshot_pin"],
              "--fast-ticks",100,"--simulate-external-outage","--select-continuity-tip","--state-dir",state)
    e=third["continuity"]
    assert third["fast_tick_index"]==6200 and e["selected"]==selected
    assert e["selection_status"]=="retained_selection"
    assert e["root"]!=selected["root"] and e["pending_after_selection"]==e["checkpoint_count"]-selected["checkpoint_count"]
    assert e["pending_after_selection"]>0
    assert not e["transaction_created"] and not e["broadcast_authorized"] and not e["settlement_verified"]


def test_scope_separation_and_no_selection_without_opt_in(clock):
    a=run(clock,"--continuity-scope",SCOPE,"--fast-ticks",50)
    b=run(clock,"--continuity-scope",OTHER,"--fast-ticks",50)
    assert a["continuity"]["root"]!=b["continuity"]["root"]
    run(clock,"--fast-ticks",50,"--select-continuity-tip",ok=False)
    run(clock,"--continuity-scope","00"*32,ok=False)
    run(clock,"--mode","REGTEST_OBSERVATION","--simulate-external-outage",ok=False)


def test_snapshot_pin_inventory_and_mode_fail_closed(clock,tmp_path):
    state=tmp_path/"native"
    doc=run(clock,"--continuity-scope",SCOPE,"--fast-ticks",60,"--select-continuity-tip","--state-dir",state)
    pin=doc["continuity_snapshot_pin"]
    assert hashlib.sha256((state/"runtime_meta.json").read_bytes()).hexdigest()==pin
    # No pin, wrong pin, wrong scope, and silent downgrade are all rejected.
    run(clock,"--continuity-scope",SCOPE,"--fast-ticks",1,"--state-dir",state,ok=False)
    run(clock,"--continuity-scope",SCOPE,"--continuity-state-pin","11"*32,"--state-dir",state,ok=False)
    run(clock,"--continuity-scope",OTHER,"--continuity-state-pin",pin,"--state-dir",state,ok=False)
    run(clock,"--state-dir",state,ok=False)
    # Mutate one component while retaining exact trusted metadata pin.
    cp=state/"checkpoints.json";cp.write_bytes(cp.read_bytes()+b" ")
    run(clock,"--continuity-scope",SCOPE,"--continuity-state-pin",pin,"--state-dir",state,ok=False)


def test_locked_and_incomplete_state_never_silently_replaced(clock,tmp_path):
    import fcntl
    state=tmp_path/"runtime"
    doc=run(clock,"--continuity-scope",SCOPE,"--fast-ticks",60,"--select-continuity-tip","--state-dir",state)
    pin=doc["continuity_snapshot_pin"]
    assert doc["continuity"]["selection_persisted"] is True
    with (state/"continuity.lock").open("rb") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        run(clock,"--continuity-scope",SCOPE,"--continuity-state-pin",pin,"--fast-ticks",1,"--state-dir",state,ok=False)
        assert hashlib.sha256((state/"runtime_meta.json").read_bytes()).hexdigest()==pin
    rec=run(clock,"--continuity-scope",SCOPE,"--continuity-state-pin",pin,"--fast-ticks",1,"--state-dir",state)
    assert rec["continuity"]["selected"]==doc["continuity"]["selected"]
    broken=tmp_path/"partial";broken.mkdir();(broken/"heartbeat.ckpt").write_bytes(b"interrupted")
    run(clock,"--continuity-scope",SCOPE,"--fast-ticks",50,"--state-dir",broken,ok=False)
    assert not (broken/"runtime_meta.json").exists()
    transient=run(clock,"--continuity-scope",SCOPE,"--fast-ticks",60,"--select-continuity-tip")
    assert transient["continuity"]["selected"] is not None and transient["continuity"]["selection_persisted"] is False


@pytest.mark.parametrize("extra", ["journal.json.tmp", "runtime_meta.json.tmp", "unknown"])
def test_restore_refuses_unpublished_or_uninventoried_files(clock, tmp_path, extra):
    state = tmp_path / "owner"
    args = ("--continuity-scope", SCOPE, "--state-dir", state)
    first = run(clock, *args, "--fast-ticks", 67)
    (state / extra).write_bytes(b"interrupted")
    before = {p.name: p.read_bytes() for p in state.iterdir()}
    run(clock, *args, "--continuity-state-pin", first["continuity_snapshot_pin"], ok=False)
    assert before == {p.name: p.read_bytes() for p in state.iterdir()}


def test_legacy_writer_cannot_reset_partial_cumulative_snapshot(clock, tmp_path):
    state = tmp_path / "owner"
    run(clock, "--continuity-scope", SCOPE, "--state-dir", state, "--select-continuity-tip")
    (state / "runtime_meta.json").unlink()
    before = {p.name: p.read_bytes() for p in state.iterdir()}
    run(clock, "--state-dir", state, ok=False)
    assert before == {p.name: p.read_bytes() for p in state.iterdir()}


def test_metadata_special_file_refused_without_blocking(clock, tmp_path):
    state = tmp_path / "owner"
    args = ("--continuity-scope", SCOPE, "--state-dir", state)
    first = run(clock, *args)
    meta = state / "runtime_meta.json"
    meta.unlink()
    os.mkfifo(meta)
    r = subprocess.run([clock, *args, "--continuity-state-pin", first["continuity_snapshot_pin"]],
                       env={"PATH": ""}, capture_output=True, timeout=3)
    assert r.returncode == 2 and not r.stdout


def test_restart_inside_epoch_matches_uninterrupted_and_one_cas_winner(clock, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    state = tmp_path / "owner"
    args = ("--continuity-scope", SCOPE, "--state-dir", state)
    first = run(clock, *args, "--fast-ticks", 67)
    cmd = [clock, *args, "--continuity-state-pin", first["continuity_snapshot_pin"],
           "--fast-ticks", "533", "--select-continuity-tip"]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: subprocess.run(cmd, capture_output=True, timeout=30,
                                                         env={"PATH": ""}), range(2)))
    assert sorted(r.returncode for r in results) == [0, 2]
    winner = json.loads(next(r.stdout for r in results if not r.returncode))
    full = run(clock, "--continuity-scope", SCOPE, "--fast-ticks", 600, "--select-continuity-tip")
    assert winner["checkpoints"] == full["checkpoints"]
    assert winner["continuity"]["selected"] == full["continuity"]["selected"]
    assert hashlib.sha256((state / "runtime_meta.json").read_bytes()).hexdigest() == winner["continuity_snapshot_pin"]


def test_missing_owner_lock_is_not_silently_recreated(clock, tmp_path):
    state = tmp_path / "owner"
    args = ("--continuity-scope", SCOPE, "--state-dir", state)
    doc = run(clock, *args)
    (state / "continuity.lock").unlink()
    run(clock, *args, "--continuity-state-pin", doc["continuity_snapshot_pin"], ok=False)
    assert not (state / "continuity.lock").exists()


def test_failed_upgrade_leaves_legacy_snapshot_usable(clock, tmp_path):
    state = tmp_path / "legacy"
    run(clock, "--state-dir", state)
    run(clock, "--continuity-scope", SCOPE, "--state-dir", state, ok=False)
    assert not (state / "continuity.lock").exists()
    assert run(clock, "--state-dir", state)["fast_tick_index"] == 120


def test_legacy_refuses_unowned_partial_components(clock, tmp_path):
    state = tmp_path / "partial"
    state.mkdir()
    (state / "heartbeat.ckpt").write_bytes(b"partial")
    run(clock, "--state-dir", state, ok=False)
    assert (state / "heartbeat.ckpt").read_bytes() == b"partial"


@pytest.mark.parametrize("options", [
    ("--continuity-scope", ""),
    ("--continuity-scope", SCOPE, "--continuity-state-pin", ""),
    ("--continuity-scope", SCOPE, "--continuity-scope", OTHER),
    ("--continuity-scope", SCOPE, "--fast-ticks", "50oops"),
    ("--continuity-scope", SCOPE, "--required-confs", "-2"),
])
def test_invalid_explicit_owner_options_cannot_start_new_state(clock, tmp_path, options):
    state = tmp_path / "missing"
    run(clock, "--state-dir", state, *options, ok=False)
    assert not state.exists()


@pytest.mark.parametrize("name", ["runtime_meta.json", "heartbeat.ckpt", "journal.json", "checkpoints.json"])
def test_truncation_never_publishes_or_repairs(clock, tmp_path, name):
    args = ("--continuity-scope", SCOPE, "--state-dir", tmp_path)
    report = run(clock, *args, "--select-continuity-tip")
    target = tmp_path / name
    target.write_bytes(target.read_bytes()[:12])
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    run(clock, *args, "--continuity-state-pin", report["continuity_snapshot_pin"], ok=False)
    assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


@pytest.mark.parametrize("scope", [(), ("--continuity-scope", SCOPE)])
def test_first_publication_respects_busy_directory(clock, tmp_path, scope):
    import fcntl
    # The two modes share a publication directory even before the first
    # continuity.lock exists. Simulate a writer inside its empty-state check.
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run(clock, *scope, "--state-dir", tmp_path, ok=False)
        assert not list(tmp_path.iterdir())
    finally:
        os.close(fd)
    run(clock, *scope, "--state-dir", tmp_path)


@pytest.mark.parametrize("name", ["heartbeat.ckpt", "journal.json", "checkpoints.json", "runtime_meta.json"])
def test_legacy_publication_preserves_interrupted_targets(clock, tmp_path, name):
    state = tmp_path / "legacy"
    state.mkdir()
    pending = state / (name + ".tmp")
    pending.write_bytes(b"unpublished")
    run(clock, "--state-dir", state, ok=False)
    assert list(state.iterdir()) == [pending]
    assert pending.read_bytes() == b"unpublished"
