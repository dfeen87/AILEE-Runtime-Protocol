"""V50F fresh two-process bidirectional local exchange qualification.

Both sides receive the other's exact signed historical proof bundle through
a bounded local socket pair and independently replay it with pinned 50E
context and 50D native tools. No listener, remote deployment, or claim of
separate administration. Public qualification keys/evidence only.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

from pilots.bridge.native import Binaries
from pilots.mainnet import chain_view as cv,peer_exchange as peer,upstream as u
from pilots.mainnet.tests.test_anchor_set import step,SECOND

ROOT=Path(__file__).parent/"fixtures"
EXCHANGE=ROOT/"peer-exchange-v50f"
INTENT=ROOT/"upstream-v50d"
COMMITMENT="056c2b41da48b0ed6092cd2e0cdeb2152b1e119811ede6f9a52989693dc4a8e7"


def load():
    raw=(EXCHANGE/"pins.json").read_bytes()
    assert cv.sha(raw)=="a3614c346f46116d5d867a7226a68ada7b592b8c152b4ab22b416f0cff7a6cd2"
    pins=json.loads(raw)
    trust=(EXCHANGE/"trust.json").read_bytes()
    assert cv.sha(trust)==pins["trust_sha256"]=="b3561f9822c789109b5d5f1c19e942f6e7671083c9582becaf4c3cc386fecd97"
    assert pins["a"]["head_body_digest"]=="a0655e9c31295096e6d6d37e5a31daf88eef12663535ebd6688afadbaaff95fa"
    assert pins["b"]["head_body_digest"]=="825b06d5ccdac823ab4ce6d140125edb17fb82b07e526b027b34990f7bc3e7ac"
    return pins,trust


def worker(side,fd):
    pins,trust=load()
    other="b" if side=="a" else "a"
    local_exchange=(EXCHANGE/f"exchange-{side}.json").read_bytes()
    assert cv.sha(local_exchange)==pins[side]["exchange_sha256"]
    # Each sender transports the complete public upstream source material.
    local=peer.pack_evidence_bundle(local_exchange,(INTENT/"intent.json").read_bytes(),
                                    u.read_bridge(ROOT/"bridge-pair-v49"),u.read_admin(INTENT))
    with socket.socket(fileno=fd) as sock:
        sock.settimeout(10)
        if side=="a":
            sock.sendall(peer.frame(local))
            remote=peer.read_frame(sock,time.monotonic()+10)
        else:
            remote=peer.read_frame(sock,time.monotonic()+10)
            sock.sendall(peer.frame(local))
    assert cv.sha(cv.canonical(json.loads(remote)["exchange"]))==pins[other]["exchange_sha256"]
    contexts=[None if i is None else step(i)[0] for i in pins[other]["context_indices"]]
    construction_pins_raw=(INTENT/"pins.json").read_bytes()
    assert cv.sha(construction_pins_raw)=="983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99"
    cp=json.loads(construction_pins_raw);assert cp.pop("commitment")==COMMITMENT
    binary=Binaries(*(os.environ[n] for n in ("BRIDGE_CLOCK","BRIDGE_CLOCK_SHA256","BRIDGE_VERIFY","BRIDGE_VERIFY_SHA256")))
    # Receive proof bytes from the socket; no local bridge/admin material is
    # passed to the verifier. The receiver independently selects trust pins,
    # native executables and contexts.
    out=peer.verify_evidence_bundle(remote,contexts,f"peer-{other}",pins[other]["head_body_digest"],trust,pins["trust_sha256"],
        COMMITMENT,binary,**cp)
    last=out["journal"]["observations"][-1]
    print(json.dumps({"receiver":f"peer-{side}","received_peer":out["peer_id"],
          "verified_head":out["head_body_digest"],"tip_hash":last["tip_hash"],"tip_height":last["tip_height"],
          "same_txid":SECOND,"anchor_block_hash":last["candidates"][SECOND]["anchor_block_hash"],
          "qualified_commitment_count":last["qualified_commitment_count"],
          "source_material_replayed":out["source_material_replayed"],
          "settlement_verified":out["settlement_verified"]},sort_keys=True))


def main():
    if len(sys.argv)==4 and sys.argv[1]=="--worker":
        assert sys.argv[2] in ("a","b")
        worker(sys.argv[2],int(sys.argv[3]))
        return
    assert len(sys.argv)==1
    left,right=socket.socketpair()
    children=[]
    env={k:os.environ[k] for k in ("BRIDGE_CLOCK","BRIDGE_CLOCK_SHA256","BRIDGE_VERIFY","BRIDGE_VERIFY_SHA256")}
    env.update(PATH="",PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1")
    try:
        for side,sock in (("a",left),("b",right)):
            children.append(subprocess.Popen([sys.executable,"-B","-m","pilots.mainnet.tests.qualify_peer_exchange",
                "--worker",side,str(sock.fileno())],pass_fds=(sock.fileno(),),env=env,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        left.close();right.close()
        results=[]
        for child in children:
            raw,err=child.communicate(timeout=35)
            assert child.returncode==0 and not err,err.decode(errors="replace")
            results.append(json.loads(raw))
        a,b=results
        assert a["receiver"]=="peer-a" and a["received_peer"]=="peer-b"
        assert b["receiver"]=="peer-b" and b["received_peer"]=="peer-a"
        assert a["same_txid"]==b["same_txid"]==SECOND
        assert a["anchor_block_hash"]!=b["anchor_block_hash"]
        assert a["qualified_commitment_count"]==b["qualified_commitment_count"]==1
        assert a["source_material_replayed"] and b["source_material_replayed"]
        assert not a["settlement_verified"] and not b["settlement_verified"]
        pins,trust=load()
        conflict=peer.detect_equivocation((EXCHANGE/"synthetic-equivocation-first.json").read_bytes(),
            (EXCHANGE/"synthetic-equivocation-second.json").read_bytes(),trust,pins["trust_sha256"])
        assert conflict["equivocation_detected"] and conflict["peer_id"]=="peer-a" and conflict["sequence"]==3
        print("V50F_TWO_WAY_PEER_GATE_PASS",json.dumps({"receivers":results,
            "honest_different_views_not_equivocation":True,"separate_synthetic_conflict_detected":True,
            "independent_administration_proven":False,"settlement_verified":False},sort_keys=True))
    finally:
        left.close();right.close()
        for child in children:
            if child.poll() is None:
                child.kill();child.wait(timeout=5)


if __name__=="__main__":
    main()
