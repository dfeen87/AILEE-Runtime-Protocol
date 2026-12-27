"""V50I: bounded, deterministic, read-only cumulative anchor cadence advice.

A quote is an untrusted public estimate, not a transaction, a spend permit,
a proof of settlement, or a guarantee of miner inclusion. No runtime mutation.
"""
from __future__ import annotations

import argparse
from decimal import Decimal, DecimalException
import http.client
import json
import ssl
import subprocess
import sys
import time

from . import chain_view as cv, observatory as obs

SOURCE="mempool.space"
PATH="/api/v1/fees/precise"
FIELDS={"fastestFee","halfHourFee","hourFee","economyFee","minimumFee"}
MAX_BODY=2048
MAX_MSAT_VB=10_000_000
MAX_TIME=(1<<63)-1

def require(ok,code):cv.require(ok,code)

def parse(raw,limit,decimal=False):
    require(type(raw) is bytes and 0<len(raw)<=limit,"ERR_FEE_BYTES")
    def pairs(items):
        out={}
        for k,v in items:
            require(k not in out,"ERR_FEE_DUPLICATE")
            out[k]=v
        return out
    def constant(_):raise cv.ViewRefused("ERR_FEE_JSON")
    try:
        data=json.loads(raw,object_pairs_hook=pairs,parse_constant=constant,
                        parse_float=Decimal if decimal else float)
    except (ValueError,RecursionError,UnicodeError,DecimalException):
        raise cv.ViewRefused("ERR_FEE_JSON") from None
    require(type(data) is dict,"ERR_FEE_JSON")
    return data

def normalized_fees(body):
    data=parse(body,MAX_BODY,True)
    require(data.keys()==FIELDS,"ERR_FEE_SCHEMA")
    out={}
    for k,v in data.items():
        require(type(v) in (int,Decimal),"ERR_FEE_RATE")
        try:
            d=Decimal(v)
            require(d.is_finite() and Decimal("0.001")<=d<=Decimal(MAX_MSAT_VB)/1000,"ERR_FEE_RATE")
            num,den=d.as_integer_ratio()
            require((num*1000)%den==0,"ERR_FEE_RATE_PRECISION")
            out[k]=(num*1000)//den
        except DecimalException:
            raise cv.ViewRefused("ERR_FEE_RATE") from None
    return out

def valid_nonce(nonce):
    return cv.lower_hex(nonce,64) and nonce!="0"*64

def quote_bytes(body,nonce,observed_at):
    require(valid_nonce(nonce) and cv.strict_int(observed_at,0,MAX_TIME),"ERR_FEE_QUOTE_CONTEXT")
    fees=normalized_fees(body)
    return cv.canonical({"version":"ailee-public-fee-quote/1","source":SOURCE,"path":PATH,
                         "nonce":nonce,"observed_at":observed_at,"body_hex":body.hex(),
                         "body_sha256":cv.sha(body),"msat_vb":fees})

def verify_quote(raw,pin,nonce,now,max_age):
    require(type(raw) is bytes and cv.lower_hex(pin,64) and cv.sha(raw)==pin,"ERR_FEE_QUOTE_PIN")
    data=parse(raw,8192)
    try:
        body_hex=data["body_hex"]
        require(type(body_hex) is str and 0<len(body_hex)<=2*MAX_BODY and len(body_hex)%2==0
                and cv.lower_hex(body_hex,len(body_hex)),"ERR_FEE_BODY")
        reconstructed=quote_bytes(bytes.fromhex(body_hex),nonce,data["observed_at"])
        require(reconstructed==raw and cv.strict_int(data["observed_at"],max(0,now-max_age),now),"ERR_FEE_STALE")
        return data
    except (ValueError,KeyError,TypeError):
        raise cv.ViewRefused("ERR_FEE_QUOTE") from None

POLICY_FIELDS={"version","scope","min_interval_ticks","base_interval_ticks","max_interval_ticks",
               "reference_msat_vb","risk_batch_checkpoints","max_unanchored_ticks",
               "max_unanchored_checkpoints","max_fee_msat_vb","max_fee_sats","estimated_vbytes",
               "max_quote_age_seconds","max_ticks_without_checkpoint"}

def verify_policy(raw,pin,scope):
    require(type(raw) is bytes and cv.lower_hex(pin,64) and cv.sha(raw)==pin,"ERR_FEE_POLICY_PIN")
    p=parse(raw,8192)
    require(p.keys()==POLICY_FIELDS and cv.canonical(p)==raw and p["version"]=="ailee-fee-policy/1"
            and p["scope"]==scope and cv.lower_hex(scope,64) and scope!="0"*64,"ERR_FEE_POLICY")
    for k in ("min_interval_ticks","base_interval_ticks","max_interval_ticks","max_unanchored_ticks"):
        require(cv.strict_int(p[k],1,1_000_000_000),"ERR_FEE_POLICY")
    require(p["min_interval_ticks"]<=p["base_interval_ticks"]<=p["max_interval_ticks"]
            and p["min_interval_ticks"]<=p["max_unanchored_ticks"],"ERR_FEE_POLICY")
    for k in ("risk_batch_checkpoints","max_unanchored_checkpoints"):
        require(cv.strict_int(p[k],1,obs.MAX_CHECKPOINTS),"ERR_FEE_POLICY")
    for k in ("reference_msat_vb","max_fee_msat_vb"):
        require(cv.strict_int(p[k],1,MAX_MSAT_VB),"ERR_FEE_POLICY")
    require(cv.strict_int(p["max_fee_sats"],1,2_100_000_000_000_000)
            and cv.strict_int(p["estimated_vbytes"],1,100_000)
            and cv.strict_int(p["max_quote_age_seconds"],1,300)
            and cv.strict_int(p["max_ticks_without_checkpoint"],1,1_000_000),"ERR_FEE_POLICY")
    return p

def ceildiv(n,d):return (n+d-1)//d

def target_ticks(p,fee_msat_vb,count):
    """Integer-only monotone price/risk window; urgency limits applied separately."""
    require(cv.strict_int(fee_msat_vb,1,MAX_MSAT_VB)
            and cv.strict_int(count,0,obs.MAX_CHECKPOINTS),"ERR_FEE_CURVE")
    denom=p["reference_msat_vb"]*(1+count//p["risk_batch_checkpoints"])
    return min(p["max_interval_ticks"],max(p["min_interval_ticks"],
                ceildiv(p["base_interval_ticks"]*fee_msat_vb,denom)))

def recommend(previous,current,*,scope,now,policy_raw,policy_pin,quote_raw,quote_pin,nonce):
    p=verify_policy(policy_raw,policy_pin,scope)
    require(cv.strict_int(now,0,MAX_TIME) and valid_nonce(nonce),"ERR_FEE_CONTEXT")
    native=obs.inspect_sample(current,scope)
    view=obs.project(previous,current,scope=scope,now=now,stall_seconds=30,max_age=60,
                     max_ticks_without_checkpoint=p["max_ticks_without_checkpoint"])
    # No settled-baseline claim: the current native phase has one immutable
    # retained selection, not a recurring mainnet settlement ledger.
    n=native["count"]
    age=native["tick"]-native["checkpoints"][0]["fast_tick_index"] if n else 0
    risk=n>0 and (n>=p["max_unanchored_checkpoints"] or age>=p["max_unanchored_ticks"])
    report={"version":"ailee-fee-advisory/1","profile":"qualification_only","scope":scope,
            "sample_sha256":current.sha256,"policy_sha256":policy_pin,"quote_sha256":None,
            "local_checkpoint_count":n,"oldest_local_checkpoint_age_ticks":age,"risk_limit_reached":risk,
            "heartbeat_status":view["heartbeat_status"],"continuity_status":view["continuity_status"],
            "fee_msat_vb":None,"estimated_fee_sats":None,"estimated_vbytes":p["estimated_vbytes"],
            "target_interval_ticks":None,"candidate":None,"independently_verified_execution_count":None,
            "local_checkpoints_per_estimated_vbyte":{"numerator":n,"denominator":p["estimated_vbytes"]},
            "fee_estimate_is_guarantee":False,"provider_freshness_independently_verified":False,
            "transaction_created":False,"broadcast_authorized":False,"execution_authorized":False,
            "settlement_verified":False,"automatic_anchoring_enabled":False}
    def status(s):return {**report,"status":s}
    if native["quarantined"] or view["heartbeat_status"]!="progressing" or view["continuity_status"] not in ("progressing","between_checkpoints"):
        return status("hold_continuity_health")
    if not native["external_connected"]:return status("hold_connectivity")
    if native["selected"] is not None:return status("hold_retained_selection")
    if not n:return status("hold_no_checkpoint")
    try:
        q=verify_quote(quote_raw,quote_pin,nonce,now,p["max_quote_age_seconds"])
    except cv.ViewRefused:
        return status("hold_fee_evidence")
    rate=max(q["msat_vb"]["hourFee"],q["msat_vb"]["minimumFee"])
    est=ceildiv(rate*p["estimated_vbytes"],1000)
    target=target_ticks(p,rate,n)
    report.update(quote_sha256=quote_pin,fee_msat_vb=rate,estimated_fee_sats=est,target_interval_ticks=target)
    if rate>p["max_fee_msat_vb"] or est>p["max_fee_sats"]:return status("hold_fee_budget")
    if not risk and age<target:return status("defer_fee_window")
    report["candidate"]={"root":native["root"],"checkpoint_count":n,"commitment_bytes":32,"proposed_anchor_count":1}
    return status("recommend_cumulative_selection")

def fetch_body():
    """Fixed HTTPS GET only, no proxy, redirects, credentials or mutation."""
    conn=http.client.HTTPSConnection(SOURCE,443,timeout=4,context=ssl.create_default_context())
    try:
        conn.request("GET",PATH,headers={"Accept-Encoding":"identity","Cache-Control":"no-cache",
                     "User-Agent":"AILEE-v50-read-only-fee-observer/1","Connection":"close"})
        with conn.getresponse() as r:
            require(r.status==200 and r.getheader("Content-Encoding","identity").lower()=="identity","ERR_FEE_HTTP")
            length=r.getheader("Content-Length")
            require(length is None or (length.isascii() and length.isdigit() and len(length)<=8 and int(length)<=MAX_BODY),"ERR_FEE_HTTP")
            body=r.read(MAX_BODY+1)
            require(0<len(body)<=MAX_BODY and (length is None or len(body)==int(length)),"ERR_FEE_HTTP")
            return body
    finally:conn.close()

def fetch_isolated(nonce,timeout_s=8):
    require(valid_nonce(nonce) and cv.strict_int(timeout_s,1,30),"ERR_FEE_CONTEXT")
    try:
        r=subprocess.run([sys.executable,"-B","-m","pilots.mainnet.fee_policy","--worker",
                          "--nonce",nonce],env={"PATH":""},capture_output=True,timeout=timeout_s)
        require(r.returncode==0 and not r.stderr and r.stdout.endswith(b"\n"),"ERR_FEE_WORKER")
        raw=r.stdout[:-1]
        verify_quote(raw,cv.sha(raw),nonce,int(time.time()),timeout_s)
        return raw
    except (OSError,subprocess.TimeoutExpired,cv.ViewRefused):
        return None

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--nonce",required=True)
    p.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    a=p.parse_args(argv)
    try:
        raw=quote_bytes(fetch_body(),a.nonce,int(time.time())) if a.worker else fetch_isolated(a.nonce)
        if raw is None:return 1
        print(raw.decode("ascii"));return 0
    except (OSError,http.client.HTTPException,cv.ViewRefused):return 1

if __name__=="__main__":sys.exit(main())
