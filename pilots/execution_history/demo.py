"""Reproducible local experiment; synthetic keys and evidence only."""
import os
import tempfile
from pathlib import Path
from ailee_interop.cbor import encode_cbor
from ailee_interop.crypto import sha256_bytes
from pilots.execution_history import profile
from pilots.execution_history.tests.operator_support import LocalOperator, cli

if not __debug__: raise RuntimeError("Demo requires assertions enabled")
os.umask(0o077)
work = Path(tempfile.mkdtemp(prefix="ailee-demo-"))
print("Synthetic private keys and artifacts:", work, flush=True)
local = LocalOperator(work)
one = local.append("one.cbor")
first, prior = local.retain(one)
two = local.append("two.cbor", nonce="2" * 32)
wdir = work / "witness"
wargs = ["--directory", wdir, "--trust", local.trust, "--trust-sha256", local.pin]
wkey = cli("witness", "init", *wargs)["witness_key"]
sigpath = work / "two.sig"
wr = cli("witness", "sign", *wargs, "--witness-key", wkey, "--bundle", two, "--out", sigpath)
assert wr["replay_performed"] is False
sig = ["--witness", sigpath, "--witness-key", wkey]
report, latest = local.retain(two, *prior, *sig)
assert report["replay_verified"] and report["retained_relation"] == "extension"
assert report["witness_evidence"] == "pinned_signature_matched"
print("PASS: two signed events, Rust Wasm replay, retained extension and witness", flush=True)
local.verify(one, *latest, error="ERR_HISTORY_ROLLBACK")
print("PASS: rollback refused", flush=True)
doc = profile.canonical(one.read_bytes())
event = doc["events"][0]
receipt = event["receipt"]
receipt["output"] = b"lies"
receipt["output_sha256"] = sha256_bytes(receipt["output"])
doc["head"] = profile.digest("event", event)
forged = work / "forged.cbor"
forged.write_bytes(encode_cbor(doc))
local.verify(forged, error="ERR_SIGNATURE_INVALID")
print("PASS: altered receipt without signature refused", flush=True)
event["signature"] = local.executor.sign("receipt", receipt)
doc["head"] = profile.digest("event", event)
false = work / "signed-false.cbor"
false.write_bytes(encode_cbor(doc))
local.verify(false, error="ERR_REPLAY_OUTPUT_MISMATCH")
print("PASS: correctly signed false output refused by independent replay", flush=True)
print("Experimental only: no historical execution, time, production authority, ZK or global non-equivocation claim.")
