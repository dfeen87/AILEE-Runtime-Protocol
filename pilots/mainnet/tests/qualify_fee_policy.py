"""Explicit local V50I gate: actual public fee quote + native simulated continuity.

No wallet, Core writes, or broadcast. The rate provider is not authoritative.
"""
import os
import secrets
import time
from pilots.mainnet import chain_view as cv, fee_policy as f
from pilots.mainnet.tests.test_fee_policy import policy, quote, SCOPE
from pilots.mainnet.tests.test_observatory import sample
from pilots.mainnet.tests.test_continuity_runtime import run

def main():
    native=os.environ["V50_CONTINUITY_CLOCK"]
    a=run(native,"--continuity-scope",SCOPE,"--fast-ticks",100)
    nonce=secrets.token_hex(32)
    raw=f.fetch_isolated(nonce)
    if raw is None:
        print("V50I_LIVE_QUOTE_UNAVAILABLE");return 1
    b=run(native,"--continuity-scope",SCOPE,"--fast-ticks",600)
    now=int(time.time())
    pr,pp=policy()
    def advise(q,nonce,policy_raw=pr,policy_pin=pp):
        return f.recommend(sample(a,now-10),sample(b,now),scope=SCOPE,now=now,
             policy_raw=policy_raw,policy_pin=policy_pin,quote_raw=q,quote_pin=cv.sha(q),nonce=nonce)
    live=advise(raw,nonce)
    low=advise(quote(1,at=now,nonce=nonce),nonce)
    high=advise(quote(10,at=now,nonce=nonce),nonce)
    assert live["fee_msat_vb"] is not None
    assert low["status"]=="recommend_cumulative_selection"
    assert high["status"]=="defer_fee_window"
    assert low["target_interval_ticks"]<high["target_interval_ticks"]
    assert low["candidate"]["proposed_anchor_count"]==1
    for result in (live,low,high):
        assert result["broadcast_authorized"] is result["transaction_created"] is result["settlement_verified"] is False
    print(cv.canonical({"live_quote":f.verify_quote(raw,cv.sha(raw),nonce,now,60),
                        "live_advisory":live,"synthetic_low":low,"synthetic_high":high}).decode("ascii"))
    print("V50I_READ_ONLY_NATIVE_FEE_GATE_PASS")
    return 0

if __name__=="__main__":raise SystemExit(main())
