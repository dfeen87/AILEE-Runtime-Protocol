"""V50B executable contract using real historical headers and scripted transport.
Scripted replies are deliberately not live mainnet observations.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

import pytest

from pilots.mainnet import chain_view as cv, observer as ob

ROOT = Path(__file__).resolve().parents[3]
ARCHIVE = ROOT / "formal/41e/spv_adapter/test_vectors/mainnet-headers-0-32262.bin"
HEIGHT = 32262
TIP = "00000000ac0ed7590ab09965d1f477df5588485944aee4797c13ef2b09f62089"
NOW = 1262158100
NONCE = "ab"*32

class Script:
    def __init__(self, fault=None):
        raw=ARCHIVE.read_bytes()
        assert hashlib.sha256(raw).hexdigest()=="fab7806edc2d4482f4cb225a4f90bd11db9d3aee525c76754c31e9f6217c7b77"
        self.raw=raw
        self.fault=fault
        self.calls=[]
        self.start=100.0
        self.tips={s.source_id:0 for s in ob.SOURCES}
        self.headers={}
        for i in range(HEIGHT-15,HEIGHT+1):
            h=raw[i*80:(i+1)*80]
            self.headers[cv.display_hash(h)]=h.hex().encode()
    def fetch(self, source, path, limit, deadline):
        self.calls.append((source.source_id,path,limit,deadline))
        if self.fault=="outage" and source==ob.SOURCES[1]:
            raise OSError("unavailable")
        if self.fault=="deadline":
            self.start+=100
        if path=="/block-height/0":
            return ("ff"*32 if self.fault=="wrong_genesis" else cv.GENESIS).encode()
        if path=="/blocks/tip/hash":
            self.tips[source.source_id]+=1
            if self.fault=="tip_changed" and self.tips[source.source_id]>1:
                return ("aa"*32).encode()
            if self.fault=="disagree" and source==ob.SOURCES[1]:
                return cv.display_hash(self.raw[(HEIGHT-1)*80:HEIGHT*80]).encode()
            if self.fault=="bad_hash": return b"../../wallet"
            return TIP.encode()
        tip=TIP if self.fault!="disagree" or source==ob.SOURCES[0] else cv.display_hash(self.raw[(HEIGHT-1)*80:HEIGHT*80])
        height=HEIGHT if tip==TIP else HEIGHT-1
        if path=="/blocks/tip/height":
            if self.fault=="height_changed" and self.tips[source.source_id]>1:
                return str(height+1).encode()
            return str(height).encode()
        if path==f"/block/{tip}":
            return json.dumps({"id":tip,"height":str(height) if self.fault=="invalid_height" else height}).encode()
        if path.startswith("/block/") and path.endswith("/header"):
            key=path.split("/")[2]
            if self.fault=="bad_header": return b"00"*80
            if self.fault=="oversized": return b"0"*10000
            return self.headers[key]
        raise AssertionError(path)
    def mono(self): return self.start
    def wall(self): return NOW


def call(script, **options):
    args=dict(request_nonce=NONCE, minimum_tip_height=HEIGHT-1, timeout_s=45,
              monotonic=script.mono, wall_time=script.wall)
    args.update(options)
    return ob.observe_round(script.fetch, **args)


def test_coherent_observation_yields_reverifiable_public_evidence():
    s=Script()
    out=call(s)
    assert out["status"]=="coherent_public_source_evidence"
    assert out["view"]["tip_hash"]==TIP and out["view"]["tip_height"]==HEIGHT
    assert out["view"]["header_count"]==12
    assert out["view"]["window_pow_and_linkage_verified"] is True
    assert out["source_independence_proven"] is False and out["settlement_verified"] is False
    assert out["live_validating_nodes_qualified"] is False
    e=out["evidence"]
    replay=cv.verify_view(cv.canonical(e["window"]),cv.canonical(e["a"]),cv.canonical(e["b"]),
        a_source=ob.SOURCES[0].source_id,b_source=ob.SOURCES[1].source_id,
        a_sha256=e["a_sha256"],b_sha256=e["b_sha256"],request_nonce=NONCE,
        now=NOW,max_age=60,minimum_tip_height=HEIGHT-1)
    assert replay==out["view"]
    assert len(s.calls)==36
    assert all(path.startswith(("/block/","/block-height/","/blocks/tip/")) for _,path,_,_ in s.calls)
    assert all(s.tips[k]==2 for k in s.tips)


@pytest.mark.parametrize("fault,expected",[
    ("outage","hold_unavailable"),("deadline","hold_deadline"),("tip_changed","hold_tip_changed"),
    ("height_changed","hold_tip_changed"),("disagree","hold_disagreement"),
    ("wrong_genesis","hold_invalid_evidence"),("bad_hash","hold_invalid_evidence"),
    ("bad_header","hold_invalid_evidence"),("oversized","hold_invalid_evidence"),
    ("invalid_height","hold_invalid_evidence"),
])
def test_observer_holds_not_settlement_after_any_fault(fault,expected):
    out=call(Script(fault))
    assert out["status"]==expected
    assert out["view"] is None and out["evidence"] is None
    assert out["settlement_verified"] is False and out["execution_authorized"] is False
    assert out["orphaning_proven"] is False


@pytest.mark.parametrize("args",[
    {"request_nonce":"00"*32},{"minimum_tip_height":True},{"minimum_tip_height":HEIGHT+1},
    {"timeout_s":0},{"timeout_s":61},{"timeout_s":True},
])
def test_bad_policy_or_height_floor_holds(args):
    out=call(Script(),**args)
    assert out["status"].startswith("hold_") and out["view"] is None


def test_subprocess_deadline_has_no_positive_verdict():
    start=time.monotonic()
    out=ob.run_isolated([sys.executable,"-c","import time; time.sleep(5)"],timeout_s=0.2)
    assert time.monotonic()-start<2
    assert out["status"]=="hold_deadline" and out["view"] is None
    assert out["execution_authorized"] is False


def test_isolated_worker_invalid_output_and_exit_fail_closed():
    for program in ("print('not json')","raise SystemExit(7)","print('{\"status\":\"coherent_public_source_evidence\"}')"):
        out=ob.run_isolated([sys.executable,"-c",program],timeout_s=2)
        assert out["status"]=="hold_unavailable" and out["evidence"] is None


def test_live_public_capture_replays_but_cannot_claim_current_freshness(monkeypatch):
    raw=(Path(__file__).parent/"fixtures/public-mainnet-981744.json").read_bytes()
    assert cv.sha(raw)=="bef83f04ed377bf0794587e67b0a0a7e7d8fde6c9041438c879163fe0de18ce4"
    report=ob.validate_worker_output(raw)
    view=report["view"]
    assert view["tip_height"]==981744 and view["start_height"]==981733
    assert view["tip_hash"]=="000000000000000000005646f2e74b23084be24d64db4e60c0faa191edef8eff"
    assert view["segment_work_hex"]=="00000000000000000000000000000000000000000005bddea8fe97b5ac139850"
    assert view["sources"][0]["observation_sha256"]=="0a8aa8d2068589c4d8b27c47ad9b9352f6bd0f547683596cdc6f88c5e1c56de8"
    assert view["sources"][1]["observation_sha256"]=="ce715b7ffa63d2c3920fd4db95b40f55f1ed04b5c41fc38cef668e36a4775160"
    assert report["live_validating_nodes_qualified"] is False
    monkeypatch.setattr(ob.time,"time",lambda: view["policy_now"]+61)
    with pytest.raises(ob.Hold):
        ob.validate_worker_output(raw,expected_nonce=view["request_nonce"],expected_floor=900000)
    manipulated=json.loads(raw)
    manipulated["settlement_verified"]=True
    with pytest.raises(ob.Hold):
        ob.validate_worker_output(cv.canonical(manipulated)+b"\n")


def test_http_transport_has_no_mutating_or_unpinned_route(monkeypatch):
    def never(*args,**kwargs):
        pytest.fail("invalid route attempted network")
    monkeypatch.setattr(ob.http.client,"HTTPSConnection",never)
    for path in ("/wallet","/tx","/block/../wallet","/block/"+("ab"*32)+"/txs","https://example.com"):
        with pytest.raises(ob.Hold):
            ob.http_get(ob.SOURCES[0],path,128,time.monotonic()+1)
    with pytest.raises(ob.Hold):
        ob.http_get(ob.PublicSource("other","example.com"),"/blocks/tip/hash",128,time.monotonic()+1)


@pytest.mark.parametrize("field", ["settlement_verified", "execution_authorized"])
def test_worker_authority_flags_are_exact_booleans(field):
    report = call(Script())
    report[field] = 0
    with pytest.raises(ob.Hold):
        ob.validate_worker_output(cv.canonical(report) + b"\n")


@pytest.mark.parametrize("feed", ["fee", "observer"])
def test_short_http_body_is_not_a_complete_response(monkeypatch, feed):
    from pilots.mainnet import fee_policy
    from pilots.mainnet.tests.test_fee_policy import quote
    from unittest.mock import MagicMock
    body = bytes.fromhex(json.loads(quote())["body_hex"]) if feed == "fee" else b"981744"
    connection = MagicMock()
    response = connection.getresponse.return_value.__enter__.return_value
    response.status = 200
    response.getheader.side_effect = lambda k, default=None: str(len(body)+1) if k == "Content-Length" else default
    response.read.return_value = body
    monkeypatch.setattr(ob.http.client, "HTTPSConnection", lambda *_a, **_kw: connection)
    if feed == "fee":
        with pytest.raises(cv.ViewRefused):
            fee_policy.fetch_body()
    else:
        with pytest.raises(ob.Hold):
            ob.http_get(ob.SOURCES[0], "/blocks/tip/height", 32, time.monotonic()+2)
    connection.close.assert_called_once()
