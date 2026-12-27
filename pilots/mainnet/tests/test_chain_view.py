"""Executable v50A contract. Expected results come from the frozen 41E archive,
not the implementation under test. Synthetic reports are not live witnesses.
"""
import hashlib
import json
from pathlib import Path

import pytest

from pilots.mainnet.chain_view import ViewRefused, verify_view

GENESIS = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
TIP = "00000000ac0ed7590ab09965d1f477df5588485944aee4797c13ef2b09f62089"
START = "0000000043767c4004f135b7ef5ab805aa24a7322bc1004846c076acd381f462"
NONCE = "ab" * 32
HEIGHT = 32262
NOW = 1262158100
ROOT = Path(__file__).resolve().parents[3]
ARCHIVE = ROOT / "formal/41e/spv_adapter/test_vectors/mainnet-headers-0-32262.bin"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture(scope="module")
def header_doc():
    data = ARCHIVE.read_bytes()
    assert digest(data) == "fab7806edc2d4482f4cb225a4f90bd11db9d3aee525c76754c31e9f6217c7b77"
    suffix = data[-16*80:]
    assert digest(suffix) == "eaf3e76ecef3ecc015027d3fd949a949be6d50d20ac067389047e1ce756f2361"
    return {"version":"ailee-mainnet-header-window/1", "network":"mainnet", "genesis":GENESIS,
            "start_height":32247, "headers_hex":[suffix[i:i+80].hex() for i in range(0,len(suffix),80)]}


def observation(source):
    return {"version":"ailee-mainnet-tip-observation/1", "network":"mainnet", "genesis":GENESIS,
            "source_id":source, "request_nonce":NONCE, "observed_at":NOW-1,
            "tip_height":HEIGHT, "tip_hash":TIP}


def call(doc, a=None, b=None, **overrides):
    a = canonical(observation("archive-a")) if a is None else a
    b = canonical(observation("archive-b")) if b is None else b
    args = dict(a_source="archive-a", a_sha256=digest(a), b_source="archive-b", b_sha256=digest(b),
                request_nonce=NONCE, now=NOW, max_age=60, minimum_tip_height=HEIGHT)
    args.update(overrides)
    return verify_view(canonical(doc) if isinstance(doc,dict) else doc, a, b, **args)


def test_actual_historical_mainnet_header_window(header_doc):
    out = call(header_doc)
    assert out["status"] == "conditionally_verified_mainnet_view"
    assert out["tip_hash"] == TIP and out["tip_height"] == HEIGHT
    assert out["start_hash"] == START and out["start_height"] == 32247
    assert out["header_count"] == 16
    assert out["segment_work_hex"] == "0000000000000000000000000000000000000000000000000000001147d2cec7"
    assert out["mtp_checks"] == 5
    # The archive includes the first changed difficulty at height 32256;
    # that boundary is accepted only under the external view pins.
    assert out["retarget_boundaries_unrecomputed"] == [32256]
    assert out["tip_agreement"] is True and out["window_pow_and_linkage_verified"] is True
    for key in ("live_mainnet_observed", "full_consensus_verified", "freshness_independently_verified",
                "source_independence_proven", "bitcoin_finality_verified", "execution_authorized",
                "settlement_verified", "global_non_equivocation"):
        assert out[key] is False


@pytest.mark.parametrize("override", [
    {"a_sha256":"00"*32}, {"b_sha256":"00"*32}, {"b_source":"archive-a"},
    {"request_nonce":"cd"*32}, {"now":NOW+61}, {"now":NOW-2}, {"max_age":0},
    {"max_age":301}, {"minimum_tip_height":HEIGHT+1}, {"now":True},
])
def test_independent_policy_and_pin_refusals(header_doc, override):
    with pytest.raises(ViewRefused):
        call(header_doc, **override)


@pytest.mark.parametrize("field,value", [
    ("network","regtest"), ("genesis","00"*32), ("version","invalid"),
    ("source_id","archive-a"), ("tip_height",HEIGHT-1), ("tip_hash","00"*32),
    ("request_nonce","cd"*32), ("observed_at",NOW+1),
    ("observed_at",NOW-61), ("observed_at",True), ("publisher_trusted",True),
])
def test_even_repinned_bad_or_divergent_observation_fails(header_doc, field, value):
    b = observation("archive-b")
    b[field] = value
    with pytest.raises(ViewRefused):
        call(header_doc, b=canonical(b))


def test_a_valid_single_report_cannot_authorize_view(header_doc):
    with pytest.raises(ViewRefused):
        call(header_doc, b=b"")
    a = canonical(observation("archive-a"))
    with pytest.raises(ViewRefused):
        call(header_doc, a=a, b=a, b_source="archive-a")


@pytest.mark.parametrize("mutation", ["wrong_network", "wrong_genesis", "wrong_start", "wrong_tip",
                                      "bad_nonce", "bad_prev", "regtest_target", "truncated", "oversized",
                                      "too_short", "noncanonical", "duplicate", "extra_field"])
def test_window_refuses_false_evidence(header_doc, mutation):
    doc = json.loads(canonical(header_doc))
    hs = doc["headers_hex"]
    if mutation == "wrong_network": doc["network"] = "regtest"
    elif mutation == "wrong_genesis": doc["genesis"] = "ff"*32
    elif mutation == "wrong_start": doc["start_height"] += 1
    elif mutation == "wrong_tip": hs[-1],hs[-2] = hs[-2],hs[-1]
    elif mutation == "bad_nonce": hs[0] = hs[0][:-2]+("00" if hs[0][-2:]!="00" else "01")
    elif mutation == "bad_prev": hs[4] = hs[4][:8]+"00"*32+hs[4][72:]
    elif mutation == "regtest_target": hs[4] = hs[4][:144]+"ffff7f20"+hs[4][152:]
    elif mutation == "truncated": hs[0] = hs[0][:-2]
    elif mutation == "oversized": doc["headers_hex"] = hs*17
    elif mutation == "too_short": doc["headers_hex"] = hs[-11:]; doc["start_height"] = HEIGHT-10
    elif mutation == "noncanonical": doc = canonical(doc)+b"\n"
    elif mutation == "duplicate": doc = b'{"network":"mainnet",'+canonical(doc)[1:]
    else: doc["trusted"] = True
    with pytest.raises(ViewRefused):
        call(doc)


def test_tip_must_be_computed_from_real_window(header_doc):
    # Two separately pinned records can agree on the wrong hash; they cannot
    # make a different valid header chain match it.
    a, b = observation("archive-a"), observation("archive-b")
    a["tip_hash"] = b["tip_hash"] = START
    with pytest.raises(ViewRefused, match="ERR_VIEW_TIP_HEADER"):
        call(header_doc, a=canonical(a), b=canonical(b))


def test_valid_pow_window_without_retarget_context_at_start(header_doc):
    doc = json.loads(canonical(header_doc))
    # First header is the historical retarget block, with no predecessor
    # in this window. Retarget calculation is still not established.
    data = ARCHIVE.read_bytes()[32256*80:32268*80]
    if len(data) < 12*80:
        # The archive ends at 32262. Exercise a prior full 12-header window
        # starting at a real epoch boundary instead.
        height = 30240
        data = ARCHIVE.read_bytes()[height*80:(height+12)*80]
    else:
        height = 32256
    doc["start_height"] = height
    doc["headers_hex"] = [data[i:i+80].hex() for i in range(0,len(data),80)]
    a,b = observation("archive-a"),observation("archive-b")
    pin = hashlib.sha256(hashlib.sha256(data[-80:]).digest()).digest()[::-1].hex()
    for report in (a,b):
        report.update(tip_height=height+11,tip_hash=pin)
    result = call(doc, a=canonical(a), b=canonical(b), minimum_tip_height=height+11)
    assert result["retarget_boundaries_unrecomputed"] == [height]


def test_cli_requires_independent_pins_and_has_no_success_on_refusal(tmp_path, header_doc):
    import subprocess
    import sys
    a,b = canonical(observation("archive-a")),canonical(observation("archive-b"))
    window,a_path,b_path = [tmp_path / x for x in ("window.json","a.json","b.json")]
    for path,raw in ((window,canonical(header_doc)),(a_path,a),(b_path,b)):
        path.write_bytes(raw)
    args=[sys.executable,"-B","-m","pilots.mainnet.chain_view",
          "--header-window",str(window),"--a-observation",str(a_path),"--b-observation",str(b_path),
          "--a-source","archive-a","--b-source","archive-b","--a-sha256",digest(a),"--b-sha256",digest(b),
          "--request-nonce",NONCE,"--now",str(NOW),"--max-age","60","--minimum-tip-height",str(HEIGHT)]
    good=subprocess.run(args,cwd=ROOT,env={},capture_output=True,check=True)
    assert json.loads(good.stdout)["tip_hash"]==TIP
    assert not good.stderr
    b_path.write_bytes(canonical({**observation("archive-b"),"observed_at":NOW-2}))
    bad=subprocess.run(args,cwd=ROOT,env={},capture_output=True)
    assert bad.returncode!=0 and not bad.stdout
    assert json.loads(bad.stderr)["error"]=="ERR_VIEW_OBSERVATION_PIN"
    b_path.unlink()
    b_path.symlink_to(a_path)
    bad=subprocess.run(args,cwd=ROOT,env={},capture_output=True)
    assert bad.returncode!=0 and not bad.stdout
    assert json.loads(bad.stderr)["error"]=="ERR_VIEW_FILE"
