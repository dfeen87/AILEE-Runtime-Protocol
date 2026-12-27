"""V50B read-only public mainnet observation sidecar.

These explorer responses are evidence obtained through two HTTPS origins, not
proof that the services run independently administered validating nodes.
This module neither imports nor controls the runtime heartbeat. The live
worker runs in a separate, hard-time-bounded process; no wallet or RPC writes.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.client
import json
import re
import ssl
import subprocess
import sys
import time

from . import chain_view as cv

WINDOW = 12
MAX_REPORT_BYTES = 32_768
OBSERVATION_MAX_AGE = 60


@dataclass(frozen=True)
class PublicSource:
    source_id: str
    host: str


SOURCES = (PublicSource("blockstream-public", "blockstream.info"),
           PublicSource("mempool-public", "mempool.space"))


class Hold(Exception):
    pass


def base_result(status, view=None, evidence=None):
    return {"version":"ailee-mainnet-observation-round/1","status":status,
            "source_kind":"public_explorer_https","view":view,"evidence":evidence,
            "live_validating_nodes_qualified":False,"source_independence_proven":False,
            "freshness_independently_verified":False,"settlement_verified":False,
            "bitcoin_finality_verified":False,"execution_authorized":False,
            "signing_authorized":False,"orphaning_proven":False}


def fail_unless(ok, status="hold_invalid_evidence"):
    if not ok:
        raise Hold(status)


def ascii_text(raw):
    try:
        return raw.decode("ascii").strip()
    except UnicodeError:
        raise Hold("hold_invalid_evidence") from None


def parse_hash(raw):
    text=ascii_text(raw)
    fail_unless(cv.lower_hex(text,64) and text!="0"*64)
    return text


def parse_height(raw):
    text=ascii_text(raw)
    fail_unless(re.fullmatch(r"0|[1-9][0-9]{0,7}",text) is not None)
    height=int(text)
    fail_unless(cv.strict_int(height,WINDOW-1,cv.MAX_HEIGHT))
    return height


def get_source_window(source, fetch, nonce, deadline, monotonic, wall_time):
    def get(path, limit):
        fail_unless(monotonic()<deadline,"hold_deadline")
        data=fetch(source,path,limit,deadline)
        fail_unless(monotonic()<deadline,"hold_deadline")
        fail_unless(type(data) is bytes and 0<len(data)<=limit)
        return data

    fail_unless(parse_hash(get("/block-height/0",128))==cv.GENESIS)
    tip=parse_hash(get("/blocks/tip/hash",128))
    height=parse_height(get("/blocks/tip/height",32))
    # Tie the separately reported height to the selected block hash.
    try:
        meta=json.loads(get("/block/"+tip,4096))
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("hold_invalid_evidence") from None
    fail_unless(type(meta) is dict and meta.get("id")==tip
                and cv.strict_int(meta.get("height"),height,height))
    reverse=[]
    current=tip
    for _ in range(WINDOW):
        encoded=ascii_text(get("/block/"+current+"/header",256))
        fail_unless(cv.lower_hex(encoded,160))
        raw=bytes.fromhex(encoded)
        fail_unless(cv.display_hash(raw)==current)
        reverse.append(encoded)
        current=raw[4:36][::-1].hex()
    final_tip=parse_hash(get("/blocks/tip/hash",128))
    final_height=parse_height(get("/blocks/tip/height",32))
    fail_unless((tip,height)==(final_tip,final_height),"hold_tip_changed")
    observed_at=wall_time()
    fail_unless(cv.strict_int(observed_at,0,(1<<63)-1))
    obs={"version":"ailee-mainnet-tip-observation/1","network":"mainnet","genesis":cv.GENESIS,
         "source_id":source.source_id,"request_nonce":nonce,"observed_at":observed_at,
         "tip_height":height,"tip_hash":tip}
    window={"version":"ailee-mainnet-header-window/1","network":"mainnet","genesis":cv.GENESIS,
            "start_height":height-WINDOW+1,"headers_hex":list(reversed(reverse))}
    return obs,window


def observe_round(fetch, *, request_nonce, minimum_tip_height, timeout_s=45, monotonic=None, wall_time=None):
    """Evaluate only one round; never reuse an earlier positive view on failure.
    The fetch callback receives an absolute deadline; an external process
    boundary supplies the hard wall-clock bound for potentially blocking I/O.
    """
    monotonic=monotonic or time.monotonic
    wall_time=wall_time or (lambda: int(time.time()))
    try:
        fail_unless(cv.lower_hex(request_nonce,64) and request_nonce!="0"*64
                    and cv.strict_int(minimum_tip_height,0,cv.MAX_HEIGHT)
                    and cv.strict_int(timeout_s,1,60),"hold_policy")
        deadline=monotonic()+timeout_s
        a,wa=get_source_window(SOURCES[0],fetch,request_nonce,deadline,monotonic,wall_time)
        b,wb=get_source_window(SOURCES[1],fetch,request_nonce,deadline,monotonic,wall_time)
        fail_unless((a["tip_hash"],a["tip_height"])==(b["tip_hash"],b["tip_height"])
                    and wa==wb,"hold_disagreement")
        now=wall_time()
        ar,br,wr=cv.canonical(a),cv.canonical(b),cv.canonical(wa)
        view=cv.verify_view(wr,ar,br,a_source=SOURCES[0].source_id,a_sha256=cv.sha(ar),
                b_source=SOURCES[1].source_id,b_sha256=cv.sha(br),request_nonce=request_nonce,
                now=now,max_age=OBSERVATION_MAX_AGE,minimum_tip_height=minimum_tip_height)
        fail_unless(monotonic()<deadline,"hold_deadline")
        evidence={"window":wa,"a":a,"b":b,"a_sha256":cv.sha(ar),"b_sha256":cv.sha(br)}
        return base_result("coherent_public_source_evidence",view,evidence)
    except Hold as exc:
        return base_result(str(exc))
    except cv.ViewRefused:
        return base_result("hold_invalid_evidence")
    except (OSError,http.client.HTTPException):
        return base_result("hold_unavailable")


def http_get(source,path,limit,deadline):
    """Deliberately restricted GET client: fixed HTTPS origins, no redirects,
    proxies, account authentication, user-supplied URLs, or mutation routes."""
    fail_unless(source in SOURCES)
    fail_unless(path in ("/block-height/0","/blocks/tip/hash","/blocks/tip/height")
        or re.fullmatch(r"/block/[0-9a-f]{64}(?:/header)?",path) is not None)
    fail_unless(cv.strict_int(limit,1,4096))
    remaining=deadline-time.monotonic()
    fail_unless(remaining>0,"hold_deadline")
    conn=http.client.HTTPSConnection(source.host,443,timeout=min(5.0,remaining),context=ssl.create_default_context())
    try:
        conn.request("GET","/api"+path,headers={"Accept-Encoding":"identity","User-Agent":"AILEE-v50-read-only-observer/1",
                                             "Cache-Control":"no-cache","Connection":"close"})
        with conn.getresponse() as response:
            if response.status!=200:
                raise Hold("hold_unavailable")
            fail_unless(response.getheader("Content-Encoding","identity").lower()=="identity")
            declared=response.getheader("Content-Length")
            if declared is not None:
                fail_unless(re.fullmatch(r"[0-9]{1,8}",declared) is not None and int(declared)<=limit)
            body=response.read(limit+1)
            fail_unless(0<len(body)<=limit and (declared is None or len(body)==int(declared)))
            return body
    finally:
        conn.close()


def validate_worker_output(raw, expected_nonce=None, expected_floor=None):
    """Validate positive worker output again before returning it to callers."""
    fail_unless(type(raw) is bytes and 0<len(raw)<=MAX_REPORT_BYTES,"hold_unavailable")
    try:
        report=json.loads(raw)
        fail_unless(type(report) is dict and cv.canonical(report)+b"\n"==raw,"hold_unavailable")
        status=report["status"]
        if status!="coherent_public_source_evidence":
            fail_unless(status in {"hold_policy","hold_deadline","hold_unavailable","hold_tip_changed",
                                  "hold_disagreement","hold_invalid_evidence"} and raw==cv.canonical(base_result(status))+b"\n",
                        "hold_unavailable")
            return report
        e,v=report["evidence"],report["view"]
        fail_unless(type(e) is dict and e.keys()=={"window","a","b","a_sha256","b_sha256"}
                    and type(v) is dict,"hold_unavailable")
        nonce,floor=v["request_nonce"],v["policy_minimum_tip_height"]
        fail_unless((expected_nonce is None or nonce==expected_nonce)
                    and (expected_floor is None or floor==expected_floor),"hold_unavailable")
        replay=cv.verify_view(cv.canonical(e["window"]),cv.canonical(e["a"]),cv.canonical(e["b"]),
                a_source=SOURCES[0].source_id,a_sha256=e["a_sha256"],
                b_source=SOURCES[1].source_id,b_sha256=e["b_sha256"],
                request_nonce=nonce,now=v["policy_now"],max_age=OBSERVATION_MAX_AGE,minimum_tip_height=floor)
        fail_unless(raw==cv.canonical(base_result(status,replay,e))+b"\n","hold_unavailable")
        if expected_nonce is not None:
            # For a live worker, independently reapply the parent's current
            # clock policy; a delayed child result cannot extend freshness.
            cv.verify_view(cv.canonical(e["window"]),cv.canonical(e["a"]),cv.canonical(e["b"]),
                a_source=SOURCES[0].source_id,a_sha256=e["a_sha256"],
                b_source=SOURCES[1].source_id,b_sha256=e["b_sha256"],
                request_nonce=expected_nonce,now=int(time.time()),max_age=OBSERVATION_MAX_AGE,minimum_tip_height=floor)
        return report
    except (ValueError,TypeError,KeyError,RecursionError) as exc:
        raise Hold("hold_unavailable") from exc


def run_isolated(args, *, timeout_s, expected_nonce=None, expected_floor=None):
    """Internal supervisor. The live caller constructs a fixed worker command.
    Unit tests use disposable children solely to exercise the hard timeout.
    """
    try:
        result=subprocess.run(args,timeout=timeout_s,capture_output=True,env={"PATH":""},check=False)
        fail_unless(result.returncode==0 and not result.stderr,"hold_unavailable")
        return validate_worker_output(result.stdout,expected_nonce,expected_floor)
    except subprocess.TimeoutExpired:
        return base_result("hold_deadline")
    except (OSError,Hold):
        return base_result("hold_unavailable")


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--request-nonce",required=True)
    p.add_argument("--minimum-tip-height",required=True,type=int)
    p.add_argument("--timeout-s",type=int,default=45)
    p.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    a=p.parse_args(argv)
    if not (cv.lower_hex(a.request_nonce,64) and a.request_nonce!="0"*64
            and cv.strict_int(a.minimum_tip_height,0,cv.MAX_HEIGHT) and cv.strict_int(a.timeout_s,1,60)):
        print(cv.canonical(base_result("hold_policy")).decode("ascii"))
        return 1
    if a.worker:
        result=observe_round(http_get,request_nonce=a.request_nonce,minimum_tip_height=a.minimum_tip_height,
                             timeout_s=a.timeout_s)
    else:
        args=[sys.executable,"-B","-m","pilots.mainnet.observer","--worker",
              "--request-nonce",a.request_nonce,"--minimum-tip-height",str(a.minimum_tip_height),
              "--timeout-s",str(a.timeout_s)]
        result=run_isolated(args,timeout_s=a.timeout_s,expected_nonce=a.request_nonce,
                            expected_floor=a.minimum_tip_height)
    print(cv.canonical(result).decode("ascii"))
    # Worker must emit structured HOLD for supervisor validation. Public CLI
    # returns nonzero for HOLD; neither exit status nor view is authorization.
    return 0 if a.worker or result["status"]=="coherent_public_source_evidence" else 1


if __name__=="__main__":
    sys.exit(main())
