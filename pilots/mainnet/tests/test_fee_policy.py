"""V50I contract: exact, risk-bounded fee advice, never transaction authority."""
import json
import pytest
from pilots.mainnet import chain_view as cv, fee_policy as f
from pilots.mainnet.tests.test_continuity_runtime import clock, run, SCOPE
from pilots.mainnet.tests.test_observatory import sample, samples

NONCE="ab"*32
POLICY=dict(version="ailee-fee-policy/1",scope=SCOPE,min_interval_ticks=50,
            base_interval_ticks=200,max_interval_ticks=2000,reference_msat_vb=1000,
            risk_batch_checkpoints=100,max_unanchored_ticks=1500,max_unanchored_checkpoints=100,
            max_fee_msat_vb=25000,max_fee_sats=5000,estimated_vbytes=200,max_quote_age_seconds=60,max_ticks_without_checkpoint=100)

def policy(**updates):
    raw=cv.canonical({**POLICY,**updates});return raw,cv.sha(raw)

def quote(rate=1,at=120,nonce=NONCE,body=None):
    body=body if body is not None else json.dumps(dict(fastestFee=rate,halfHourFee=rate,hourFee=rate,
                                                       economyFee=rate,minimumFee=rate)).encode()
    return f.quote_bytes(body,nonce,at)

@pytest.fixture(scope="module")
def unselected(clock):
    a=run(clock,"--continuity-scope",SCOPE,"--fast-ticks",100)
    b=run(clock,"--continuity-scope",SCOPE,"--fast-ticks",600)
    return sample(a,110),sample(b,120)

def advice(pair,rate=1,*,p=None,q=None,now=120):
    a,b=pair
    pr,pp=p or policy()
    qr=q if q is not None else quote(rate)
    return f.recommend(a,b,scope=SCOPE,now=now,policy_raw=pr,policy_pin=pp,
                       quote_raw=qr,quote_pin=cv.sha(qr) if qr else None,nonce=NONCE)

def test_low_cost_selects_one_cumulative_tip_high_cost_defers(unselected):
    lo=advice(unselected,1);hi=advice(unselected,10)
    assert lo["status"]=="recommend_cumulative_selection"
    assert hi["status"]=="defer_fee_window"
    assert lo["target_interval_ticks"] < hi["target_interval_ticks"]
    assert lo["candidate"]["root"]==json.loads(unselected[1].raw)["continuity"]["root"]
    assert lo["candidate"]["commitment_bytes"]==32 and lo["candidate"]["proposed_anchor_count"]==1
    assert lo["estimated_fee_sats"]==200 and hi["estimated_fee_sats"]==2000
    assert lo["independently_verified_execution_count"] is None
    assert lo["local_checkpoints_per_estimated_vbyte"]=={"numerator":lo["local_checkpoint_count"],"denominator":200}
    assert lo["broadcast_authorized"] is lo["transaction_created"] is lo["execution_authorized"] is False

def test_curve_monotonic_risk_and_fee_and_bounded():
    raw,pin=policy()
    p=f.verify_policy(raw,pin,SCOPE)
    for count in (1,10,100,1000):
        vals=[f.target_ticks(p,n,count) for n in range(100,25001,137)]
        assert vals==sorted(vals) and all(50<=x<=2000 for x in vals)
    for rate in (100,1000,25000):
        vals=[f.target_ticks(p,rate,n) for n in range(1,1001,10)]
        assert vals==sorted(vals,reverse=True)

def test_risk_deadline_never_overrides_fee_budget(unselected):
    r=advice(unselected,10,p=policy(max_unanchored_ticks=400,max_fee_sats=100))
    assert r["status"]=="hold_fee_budget" and r["risk_limit_reached"]
    assert r["candidate"] is None and r["broadcast_authorized"] is False
    r=advice(unselected,10,p=policy(max_unanchored_ticks=400))
    assert r["status"]=="recommend_cumulative_selection" and r["risk_limit_reached"]

def test_selected_prefix_cannot_be_replaced_and_outage_keeps_local_work(samples):
    r=advice((samples[0],samples[1]),1,q=quote(at=110),now=110)
    assert r["status"]=="hold_retained_selection" and r["candidate"] is None
    r=advice((samples[1],samples[2]),1)
    assert r["status"]=="hold_connectivity" and r["candidate"] is None
    assert r["local_checkpoint_count"]==16

def test_quote_stale_absent_and_nonce_replay_hold(unselected):
    for q in (b"",quote(at=1),quote(nonce="cd"*32),quote(at=121)):
        assert advice(unselected,q=q)["status"]=="hold_fee_evidence"

@pytest.mark.parametrize("body",[b'{"hourFee":1,"hourFee":2}',b'{"fastestFee":true,"halfHourFee":1,"hourFee":1,"economyFee":1,"minimumFee":1}',
    b'{"fastestFee":1,"halfHourFee":1,"hourFee":0.0001,"economyFee":1,"minimumFee":1}',
    b'{"fastestFee":1,"halfHourFee":1,"hourFee":0,"economyFee":1,"minimumFee":1}'])
def test_bad_provider_response_refuses(body):
    with pytest.raises(cv.ViewRefused):quote(body=body)

def test_decimal_quote_and_ceil_fee(unselected):
    r=advice(unselected,0.123,p=policy(estimated_vbytes=201))
    assert r["fee_msat_vb"]==123 and r["estimated_fee_sats"]==25

def test_pin_and_policy_substitution_refuses(unselected):
    with pytest.raises(cv.ViewRefused):advice(unselected,p=(policy()[0],"00"*32))
    with pytest.raises(cv.ViewRefused):advice(unselected,p=policy(estimated_vbytes=True))
    q=quote()
    a,b=unselected;pr,pp=policy()
    r=f.recommend(a,b,scope=SCOPE,now=120,policy_raw=pr,policy_pin=pp,quote_raw=q,
                  quote_pin="00"*32,nonce=NONCE)
    assert r["status"]=="hold_fee_evidence"

def test_stale_or_stalled_heartbeat_never_recommends(samples):
    r=advice((samples[2],samples[3]),1,q=quote(at=180),now=180)
    assert r["status"]=="hold_continuity_health"


def test_exact_rate_precision_never_rounds_to_a_valid_quote():
    with pytest.raises(cv.ViewRefused):
        quote(body=b'{"fastestFee":1,"halfHourFee":1,"hourFee":1.000000000000000000000000000000001,"economyFee":1,"minimumFee":1}')

def test_timeout_and_invalid_worker_output_never_reuse_quote(monkeypatch):
    import subprocess
    def timeout(args,**kw):
        assert args[1:5]==["-B","-m","pilots.mainnet.fee_policy","--worker"]
        assert kw["timeout"]==1 and kw["env"]=={"PATH":""}
        raise subprocess.TimeoutExpired(args,1)
    monkeypatch.setattr(f.subprocess,"run",timeout)
    assert f.fetch_isolated(NONCE,1) is None
    def malformed(args,**kw):
        return subprocess.CompletedProcess(args,0,stdout=b"{}\n",stderr=b"")
    monkeypatch.setattr(f.subprocess,"run",malformed)
    assert f.fetch_isolated(NONCE,1) is None

def test_advice_to_explicit_native_selection_preserves_exact_root(clock,tmp_path):
    state=tmp_path/"policy-runtime"
    args=("--continuity-scope",SCOPE,"--state-dir",state)
    before=run(clock,*args,"--fast-ticks",100,"--simulate-external-outage")
    before_sample=sample(before,110,(state/"runtime_meta.json").read_bytes())
    ready=run(clock,*args,"--continuity-state-pin",before["continuity_snapshot_pin"],"--fast-ticks",500)
    metadata=(state/"runtime_meta.json").read_bytes()
    ready_sample=sample(ready,120,metadata)
    assert ready["continuity"]["selected"] is None
    low=advice((before_sample,ready_sample),1)
    high=advice((before_sample,ready_sample),10)
    assert high["status"]=="defer_fee_window" and high["candidate"] is None
    assert low["status"]=="recommend_cumulative_selection"
    assert (state/"runtime_meta.json").read_bytes()==metadata
    # The independent operator, not the public quote, explicitly selects the
    # native latest cumulative tip with its retained snapshot CAS pin.
    chosen=run(clock,*args,"--continuity-state-pin",ready["continuity_snapshot_pin"],
               "--fast-ticks",0,"--select-continuity-tip")
    assert chosen["continuity"]["selected"]["root"]==low["candidate"]["root"]
    assert chosen["continuity"]["selected"]["checkpoint_count"]==low["candidate"]["checkpoint_count"]
    assert chosen["continuity"]["broadcast_authorized"] is False
    run(clock,*args,"--continuity-state-pin",ready["continuity_snapshot_pin"],
        "--fast-ticks",0,"--select-continuity-tip",ok=False)


def test_frequent_samples_cannot_hide_missed_checkpoint_deadline(clock):
    # A one-tick sample interval cannot reset the age of the latest checkpoint.
    d = run(clock, "--continuity-scope", SCOPE, "--fast-ticks", 600)
    last = d["continuity"]["last_tick"]
    a, b = (sample({**d, "fast_tick_index": last + age}, at)
            for age, at in [(99, 119), (100, 120)])
    assert advice((a, b))["status"] == "hold_continuity_health"


def test_conflicting_selection_status_never_recommends(unselected):
    a, b = unselected
    d = json.loads(b.raw)
    d["continuity"]["selection_status"] = "retained_selection"
    with pytest.raises(cv.ViewRefused):
        advice((a, sample(d, b.sampled_at)))


def test_mismatched_scope_and_independent_limits(unselected):
    a, b = unselected
    d = json.loads(a.raw)
    d["continuity"]["scope"] = "ed" * 32
    with pytest.raises(cv.ViewRefused):
        advice((sample(d, a.sampled_at), b))
    for ceiling in [dict(max_fee_msat_vb=122), dict(max_fee_sats=24)]:
        r = advice(unselected, 0.123, p=policy(max_unanchored_checkpoints=1, **ceiling))
        assert r["risk_limit_reached"] and r["status"] == "hold_fee_budget" and r["candidate"] is None
    raw, pin = policy(base_interval_ticks=10**9, max_interval_ticks=10**9, estimated_vbytes=100000,
                      max_fee_msat_vb=10**7, max_fee_sats=2100000000000000)
    assert f.target_ticks(f.verify_policy(raw, pin, SCOPE), 10**7, 16384) == 10**9
    assert advice(unselected, 10000, p=(raw, pin))["estimated_fee_sats"] == 10**9
