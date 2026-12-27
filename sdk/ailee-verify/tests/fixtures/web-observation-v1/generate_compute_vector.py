#!/usr/bin/env python3
"""Independent standard-library vector for the closed synthetic byte profile."""
from pathlib import Path
import base64, hashlib, json, struct

root = Path(__file__).resolve().parent
snap = json.loads((root / "synthetic-snapshot.json").read_text())
data = base64.b64decode(snap["body_base64"], validate=True)
policy = ("ailee-web-byte-profile/1;max-body=1048576;chunk=power-of-two-256..65536;"
          "histogram=256-byte-values;ascii-printable=32..126;ascii-whitespace=9,10,11,12,13,32;"
          "lf=10;nul=0;utf8=strict;tree=sha256-indexed-len-leaves-ordered-pair-duplicate-last-empty-domain;"
          "root=body-length-chunk-size-leaf-count-tree;no-network,no-code-execution,no-authority")
prefix = b"ailee-web-compute/1/"
def H(tag, *parts):
    return hashlib.sha256(prefix + tag.encode() + b"\0" + b"".join(parts)).digest()
def compact(obj):
    return json.dumps(obj,separators=(",",":"),ensure_ascii=False).encode()
def tree(data, chunk):
    parts = [data[i:i+chunk] for i in range(0,len(data),chunk)]
    nodes = [H("chunk",struct.pack(">II",i,len(p)),p) for i,p in enumerate(parts)] or [H("empty")]
    while len(nodes)>1:
        nodes = [H("node",nodes[i],nodes[i+1] if i+1<len(nodes) else nodes[i]) for i in range(0,len(nodes),2)]
    return len(parts),H("root",struct.pack(">QII",len(data),chunk,len(parts)),nodes[0]).hex()
def vector(data,chunk):
    request=dict(workload="ailee-web-byte-profile/1",policy_sha256=H("policy",policy.encode()).hex(),
                 body_sha256=hashlib.sha256(data).hexdigest(),body_bytes=len(data),chunk_bytes=chunk)
    hist=[data.count(i) for i in range(256)]
    try: data.decode("utf8"); utf8=True
    except UnicodeDecodeError: utf8=False
    count,chunk_root=tree(data,chunk)
    result=dict(byte_count=len(data),ascii_printable_bytes=sum(hist[32:127]),
                ascii_whitespace_bytes=sum(hist[i] for i in (9,10,11,12,13,32)),
                non_ascii_bytes=sum(hist[128:]),line_feed_count=hist[10],nul_bytes=hist[0],
                distinct_byte_values=sum(n>0 for n in hist),utf8_valid=utf8,byte_histogram=hist,
                chunk_count=count,chunk_root_sha256=chunk_root)
    request_hash=H("request",compact(request))
    result_hash=H("result",compact(result))
    return dict(version="ailee-web-computation-receipt/1",request=request,request_sha256=request_hash.hex(),
                result=result,result_sha256=result_hash.hex(),receipt_sha256=H("receipt",request_hash,result_hash).hex())
receipt=vector(data,256)
(root/"byte-profile-256-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
print("receipt:",receipt["receipt_sha256"])
print("empty root:",tree(b"",256)[1])
print("odd root:",tree(bytes(i%251 for i in range(700)),256)[1])
