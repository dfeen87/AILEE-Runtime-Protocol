#!/usr/bin/env python3
"""Create the exact synthetic 1 MiB workload used for the local 1.8D benchmark."""
import argparse, base64, hashlib, json
from pathlib import Path
parser=argparse.ArgumentParser()
parser.add_argument("output",type=Path,help="new file; existing files are not overwritten")
args=parser.parse_args()
pattern=b"<html><title>Synthetic AILEE evidence benchmark</title><p>0123456789 ABC abc.</p>\n"
body=(pattern*((1048576+len(pattern)-1)//len(pattern)))[:1048576]
observation=dict(profile="ailee-web-observation/1",url="https://benchmark.example.org/",
    observed_at_unix_seconds=1798400000,remote_ip="8.8.8.8",status_code=200,
    media_type="text/html",body_bytes=len(body),body_sha256=hashlib.sha256(body).hexdigest(),
    tls_leaf_certificate_sha256="a"*64,redirect_not_followed=False)
snapshot=dict(version="ailee-web-snapshot/1",observation=observation,
    observation_sha256=hashlib.sha256(b"ailee-web-observation/1\0"+json.dumps(observation,separators=(",",":")).encode()).hexdigest(),
    body_base64=base64.b64encode(body).decode())
with args.output.open("x",encoding="utf-8") as f:
    json.dump(snapshot,f,separators=(",",":"))
    f.write("\n")
print("Synthetic body SHA-256:",observation["body_sha256"])
