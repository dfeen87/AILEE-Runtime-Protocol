"""Recipient-local trust and strict portable collective quote replay."""
from dataclasses import asdict, replace
import json
import os
import subprocess
import sys

import pytest

from pilots.mainnet import chain_view as cv
from . import lab, model as m


@pytest.fixture(scope="module")
def reviewed(tmp_path_factory):
    root = tmp_path_factory.mktemp("portable")
    plan, batch, keys = lab.cohort(root, 4)
    slot = root / "slot"
    slot.mkdir(mode=0o700)
    terms, approvals, _ = lab.consent((plan, batch, keys), slot)
    return plan, batch, keys, terms, approvals


def package(reviewed):
    from . import interchange as i
    plan, batch, _, terms, approvals = reviewed
    return i.export_package(plan, batch, terms, approvals)


def pins(reviewed):
    from . import interchange as i
    plan, _, _, terms, _ = reviewed
    return m.policy(plan), terms.commitment, i.review_pin(terms)


def test_portable_replay_and_fee_accounting(reviewed):
    from . import interchange as i
    plan, _, _, terms, _ = reviewed
    out = i.verify_package(plan, *pins(reviewed), package(reviewed))
    assert out["modeled_total_sat"] == 468
    assert out["modeled_separate_sat"] == 1872
    assert out["modeled_savings_sat"] == 1404
    assert out["modeled_shares_sat"] == {"a":117,"b":117,"c":117,"d":117}
    assert out["scoped_records"] == 16 and out["unique_payloads"] == 4
    assert out["commitment"] == terms.commitment
    assert out["signature_consent_verified"] is True
    for field in ("operational_authority", "bitcoin_inclusion_verified", "freshness_verified",
                  "independent_administration_verified", "execution_verified", "broadcast"):
        assert out[field] is False


@pytest.mark.parametrize("index", [0, 1, 2])
def test_independent_pins_required(reviewed, index):
    from . import interchange as i
    plan, *_ = reviewed
    bad = list(pins(reviewed))
    bad[index] = "ab"*32
    with pytest.raises(cv.ViewRefused):
        i.verify_package(plan, *bad, package(reviewed))


@pytest.mark.parametrize("attack", ["magic", "truncate", "trailing", "zero_length",
                                     "oversize_length", "noncanonical", "signature",
                                     "changed_terms", "no_signatures", "reordered_signatures",
                                     "extra_field", "bool_rate", "tampered_frame"])
def test_corrupt_package_refused(reviewed, attack):
    from . import interchange as i
    plan, _, keys, terms, approvals = reviewed
    raw = package(reviewed)
    n = len(i.MAGIC)
    length = int.from_bytes(raw[n:n+4], "big")
    header = json.loads(raw[n+4:n+4+length])
    frame = raw[n+4+length:]
    if attack == "magic": raw = b"X" + raw[1:]
    elif attack == "truncate": raw = raw[:-1]
    elif attack == "trailing": raw += b"x"
    elif attack == "zero_length": raw = raw[:n]+bytes(4)+raw[n+4:]
    elif attack == "oversize_length": raw = raw[:n]+(2**32-1).to_bytes(4,"big")+raw[n+4:]
    else:
        if attack == "signature": header["approvals"][0] = header["approvals"][1]
        if attack == "changed_terms":
            changed = replace(terms, rate=1000)
            header = {"terms":asdict(changed),"approvals":list(lab.approve(keys,changed))}
        if attack == "no_signatures": header["approvals"] = []
        if attack == "reordered_signatures": header["approvals"].reverse()
        if attack == "extra_field": header["authority"] = True
        if attack == "bool_rate": header["terms"]["rate"] = True
        if attack == "tampered_frame": frame = frame[:-1] + bytes([frame[-1]^1])
        encoded = cv.canonical(header)
        if attack == "noncanonical": encoded += b" "
        raw = i.MAGIC+len(encoded).to_bytes(4,"big")+encoded+frame
    with pytest.raises(cv.ViewRefused):
        i.verify_package(plan, *pins(reviewed), raw)


def test_resigned_but_outside_policy_refused(reviewed):
    from . import interchange as i, measure
    plan, batch, keys, terms, _ = reviewed
    changed = replace(terms, rate=20_001, ceiling=5000)
    header = cv.canonical({"terms": asdict(changed), "approvals":lab.approve(keys,changed)})
    raw = i.MAGIC+len(header).to_bytes(4,"big")+header+measure.export(batch)
    with pytest.raises(cv.ViewRefused):
        i.verify_package(plan, m.policy(plan), terms.commitment, i.review_pin(changed), raw)


def test_cli_recipient_owns_plan_and_pins(reviewed, tmp_path):
    from . import interchange as i
    plan, *_ = reviewed
    sender = tmp_path / "sender"
    recipient = tmp_path / "recipient"
    sender.mkdir()
    recipient.mkdir()
    blob = sender / "collective.bin"
    blob.write_bytes(package(reviewed))
    local = recipient / "plan.json"
    local.write_bytes(cv.canonical(asdict(plan)))
    policy, commitment, review = pins(reviewed)
    args = [sys.executable, "-B", "-m", "research.collective.interchange",
            "--package", str(blob), "--plan", str(local), "--policy-pin", policy,
            "--commitment-pin", commitment, "--review-pin", review]
    result = subprocess.run(args, capture_output=True, env={**os.environ, "PATH":""}, timeout=20)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["modeled_savings_sat"] == 1404
    bad = args[:-1]+["ab"*32]
    result = subprocess.run(bad, capture_output=True, timeout=20)
    assert result.returncode == 1 and not result.stdout and b"REFUSED" in result.stderr
    local.write_bytes(local.read_bytes()+b" ")
    result = subprocess.run(args, capture_output=True, timeout=20)
    assert result.returncode == 1 and not result.stdout


@pytest.mark.parametrize("n", [1, 2, 3, 4])
def test_scaled_exact_split(tmp_path, n):
    from . import interchange as i
    root = tmp_path / "operators"
    root.mkdir()
    plan, batch, keys = lab.cohort(root, n)
    slot = tmp_path / "slot"
    slot.mkdir(mode=0o700)
    terms, _, _ = lab.consent((plan,batch,keys), slot)
    # 234 vB * 2001 msat/vB rounds up to 469 sat.
    terms = replace(terms, rate=2001)
    raw = i.export_package(plan,batch,terms,lab.approve(keys,terms))
    result = i.verify_package(plan,m.policy(plan),terms.commitment,i.review_pin(terms),raw)
    amounts = list(result["modeled_shares_sat"].values())
    assert sum(amounts) == 469 and max(amounts)-min(amounts) <= 1
    assert result["modeled_savings_sat"] == 469*(n-1)
    assert result["unique_payloads"] == 4 and result["scoped_records"] == 4*n


@pytest.mark.parametrize("attack", ["symlink", "fifo", "directory", "empty", "overlong"])
def test_bounded_file_reader(tmp_path, attack):
    from . import interchange as i
    target = tmp_path / "target"
    if attack == "symlink":
        source = tmp_path / "real"
        source.write_bytes(b"x")
        target.symlink_to(source)
    elif attack == "fifo": os.mkfifo(target)
    elif attack == "directory": target.mkdir()
    elif attack == "empty": target.write_bytes(b"")
    else: target.write_bytes(b"x"*1025)
    with pytest.raises((OSError, cv.ViewRefused)):
        i.read_file(target,1024)


@pytest.mark.parametrize("field,value", [("sequence", True), ("max_count", 9),
                                        ("member", "bad member"), ("key", 1)])
def test_malformed_recipient_plan(reviewed,field,value):
    from . import interchange as i
    plan,*_ = reviewed
    doc = json.loads(cv.canonical(asdict(plan)))
    doc["roster"][0][field] = value
    with pytest.raises(cv.ViewRefused):
        i.decode_plan(cv.canonical(doc))
