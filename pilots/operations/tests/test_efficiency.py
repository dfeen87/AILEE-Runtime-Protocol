"""Contract-first measurements and bounded request-local proof pairing."""
import json
import subprocess
import sys
from dataclasses import replace

import pytest

from pilots.mainnet import chain_view as cv, evidence_density as d
from pilots.mainnet.tests.test_evidence_density import context
from pilots.mainnet.tests.test_observatory import capsule_context, samples, clock
from pilots.mainnet.tests.test_upstream import bridge, binaries


def test_frozen_portable_workload_pins_and_mutation(tmp_path, monkeypatch):
    import base64
    from pilots.operations import benchmark as b

    original = b.frozen_selection()
    assert cv.sha(original.raw) == b.NATIVE_SAMPLE_PIN
    assert cv.sha(original.snapshot_meta) == b.NATIVE_META_PIN
    for name in ("paired-native-sample.b64", "paired-native-meta.b64"):
        (tmp_path / name).write_bytes((b.FIXTURE / name).read_bytes())
    monkeypatch.setattr(b, "FIXTURE", tmp_path)
    for name in ("paired-native-sample.b64", "paired-native-meta.b64"):
        path = tmp_path / name
        data = path.read_bytes()
        raw = bytearray(base64.b64decode(data[:-1], validate=True))
        raw[0] ^= 1
        path.write_bytes(base64.b64encode(raw) + b"\n")
        with pytest.raises(cv.ViewRefused, match="ERR_WORKLOAD_PIN"):
            b.frozen_selection()
        path.write_bytes(data)
    assert b.frozen_selection() == original


def test_baseline_entry_point():
    result = subprocess.run([sys.executable, "-B", "-m", "pilots.operations.benchmark", "--baseline",
                             "--rounds", "1"], capture_output=True, timeout=180)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["energy_joules"] is report["joules_per_record"] is None
    assert report["input_sha256"] == "24c2bf819c2b08267c1631031f84b16e867d3eb747db7c0a79afe637dfa76ca7"
    assert {s["case"] for s in report["samples"]} == {"cold", "warm", "noisy", "restart"}
    for row in report["samples"]:
        assert row["mode"] == "baseline" and row["records"] == 4
        assert row["output_sha256"] == "9a7ed0c7cdbddbe11fbebd4af36b56bed481defc8e0f87266aac3c6f3d3f730b"
        assert row["subprocesses"] > 0 and row["write_opens"] > 0
        assert row["elapsed_ns"] > 0 and row["cpu_ns"] > 0 and row["correct"]


def material(context):
    result = d.build(context)
    return (cv.canonical(result["manifest"]), result["commitment"],
            tuple(cv.canonical(d.member_proof(result, i)) for i in range(2)))


def test_exact_pair_no_cross_request_verdict(context, monkeypatch):
    from pilots.mainnet import upstream, anchor_set
    raw, pin, proofs = material(context)
    expected = tuple(d.verify_member(raw, pin, p, context) for p in proofs)
    calls = {"intent": 0, "candidate": 0}
    for module, name, key in [(upstream, "verify_intent", "intent"), (anchor_set, "_proof", "candidate")]:
        fn = getattr(module, name)

        def counted(*args, _fn=fn, _key=key, **kwargs):
            calls[_key] += 1
            return _fn(*args, **kwargs)

        monkeypatch.setattr(module, name, counted)
    for i in (1, 2):
        assert d.verify_pair(raw, pin, proofs, context) == expected
        assert calls == {"intent": i, "candidate": i*9}
    with pytest.raises(cv.ViewRefused):
        d.verify_pair(raw, pin, proofs, replace(context, b_head="aa"*32))
    bad = replace(context.capsule.binaries, clock_sha256="aa"*32)
    with pytest.raises(cv.ViewRefused):
        d.verify_pair(raw, pin, proofs, replace(context, capsule=replace(context.capsule, binaries=bad)))


def test_no_partial_batch_or_rehashed_output(context):
    raw, pin, proofs = material(context)
    a, b = proofs
    for bad in ((), (a,), (a, a), (b, a), (a, b, a), (a, b+b" "), (a, b"x"*20000),
                (a, cv.canonical({**json.loads(b), "sibling": "ab"*32}))):
        with pytest.raises(cv.ViewRefused):
            d.verify_pair(raw, pin, bad, context)
    changed = cv.canonical({**json.loads(raw), "independently_replayed_execution_records": 9000})
    altered = tuple(cv.canonical({**json.loads(p), "commitment": d.commit(changed)}) for p in proofs)
    with pytest.raises(cv.ViewRefused):
        d.verify_pair(changed, d.commit(changed), altered, context)


def test_scoped_load_is_advice_only(monkeypatch):
    from pilots.operations import metrics as m
    monkeypatch.setattr(m.os, "getloadavg", lambda: (9999.0, 1.0, 1.0))
    sample = m.capture()
    now = sample.monotonic_ns
    assert sample.source == "os.getloadavg/1m" and sample.power_watts is None
    assert m.suggest_delay_ns(sample, now, now+100_000_000, 20_000_000) == 10_000_000
    assert m.suggest_delay_ns(sample, now, now+20_000_000, 20_000_000) == 0
    for bad in (replace(sample, pid=0), replace(sample, source="model"),
                replace(sample, load=float("nan")), replace(sample, load=float("inf")),
                replace(sample, monotonic_ns=now+1), replace(sample, monotonic_ns=now-2_000_000_000)):
        assert m.suggest_delay_ns(bad, now, now+100_000_000, 0) == 0
    monkeypatch.setattr(m.os, "getloadavg", lambda: (_ for _ in ()).throw(OSError()))
    assert m.capture().load is None


def test_measurement_refuses_changed_input_before_work(monkeypatch):
    from pilots.operations import benchmark as b
    monkeypatch.setattr(b.sys, "argv", ["benchmark", "--rounds", "1"])
    monkeypatch.setattr(b, "workload", lambda: (b"{}", "ab"*32, (b"{}", b"{}"), None))
    monkeypatch.setattr(b, "run", lambda *args: pytest.fail("unselected benchmark input reached replay"))
    with pytest.raises(cv.ViewRefused, match="ERR_WORKLOAD_PIN"):
        b.main()


def test_host_counters_never_become_physical_proof(monkeypatch):
    import plistlib
    from pilots.operations import metrics as m
    monkeypatch.setattr(sys, "platform", "darwin")
    data = [{"IsCharging": True, "ExternalConnected": True, "SerialNumber": "private",
             "PowerTelemetryData": {"SystemPowerIn": 90, "WallEnergyEstimate": 45,
                                    "SystemEnergyConsumed": True, "BatteryPower": -3}}]
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: plistlib.dumps(data))
    sample = m.host_counters()
    assert sample["source"] == "IORegistry/AppleSmartBattery/PowerTelemetryData"
    assert sample["raw"] == {"SystemPowerIn": 90, "BatteryPower": -3}
    assert sample["charging"] and sample["external_power"] and sample["observed_ns"] > 0
    assert "private" not in str(sample) and "joules" not in sample
    for bad in (b"", plistlib.dumps([]), plistlib.dumps([{"PowerTelemetryData": []}])):
        monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: bad)
        assert m.host_counters() is None
    monkeypatch.setattr(sys, "platform", "linux")
    assert m.host_counters() is None


def test_existing_density_gate_can_opt_in():
    result = subprocess.run([sys.executable, "-B", "-m", "pilots.mainnet.tests.qualify_evidence_density",
                             "--paired-members"], capture_output=True, timeout=150)
    assert result.returncode == 0, result.stderr
    label, raw = result.stdout.split(b" ", 1)
    report = json.loads(raw)
    assert label == b"V50J_COMPACT_EVIDENCE_DENSITY_GATE_PASS"
    assert report["paired_members"] is True and report["mainnet_anchored"] is False
    assert report["qualified_counts"] == [1, 0, 1] and report["independently_replayed_execution_records"] == 4
