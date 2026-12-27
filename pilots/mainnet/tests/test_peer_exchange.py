"""Contract-first tests: individually valid Bitcoin views may conflict;
only the same pinned peer's immutable sequence conflict is equivocation.
"""
import hashlib
import json
import socket
import struct
import threading
import time

import pytest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils

from pilots.mainnet import chain_view as cv,upstream as u,peer_exchange as p
from pilots.mainnet.tests.test_upstream import bridge,binaries
from pilots.mainnet.tests.test_anchor_set import make_sequence,record_hash,INTENT,COMMITMENT,SECOND,REPLACEMENT
from pilots.mainnet.tests.test_administration import ORDER

RUN="45"*32
INTENT_PIN="09ab45247162108b149561da6572325a6f8cc9bda742e36c55adf39b8f6ee2a8"
KEYS={"peer-a":ec.derive_private_key(91,ec.SECP256R1()),"peer-b":ec.derive_private_key(92,ec.SECP256R1())}
SIGN_DOMAIN=b"ailee-mainnet-peer-observation-1/signature\0"
BODY_DOMAIN=b"ailee-mainnet-peer-observation-1/body\0"


def public(peer):
    return KEYS[peer].public_key().public_bytes(serialization.Encoding.X962,
         serialization.PublicFormat.CompressedPoint).hex()


def trust():
    return cv.canonical({"version":"ailee-mainnet-peer-exchange-trust/1","run_id":RUN,"network":"regtest",
        "commitment":COMMITMENT,"intent_sha256":INTENT_PIN,"minimum_confirmations":3,"qualification_only":True,
        "a":{"peer_id":"peer-a","public_key":public("peer-a")},
        "b":{"peer_id":"peer-b","public_key":public("peer-b")}})


def sign(peer,body):
    r,s=utils.decode_dss_signature(KEYS[peer].sign(SIGN_DOMAIN+cv.canonical(body),ec.ECDSA(hashes.SHA256())))
    sig=(r.to_bytes(32,"big")+min(s,ORDER-s).to_bytes(32,"big")).hex()
    return cv.canonical({"version":"ailee-mainnet-peer-observation/1","body":body,"signature":sig})


def body_head(envelope):
    return hashlib.sha256(BODY_DOMAIN+cv.canonical(json.loads(envelope)["body"])).hexdigest()


def signed_sequence(peer,indices,mutate=None,trust_raw=None):
    trust_raw=trust() if trust_raw is None else trust_raw
    records,contexts,_=make_sequence(indices); envelopes=[];head="0"*64
    for i,raw in enumerate(records,1):
        body={"version":"ailee-mainnet-peer-observation-body/1","trust_sha256":cv.sha(trust_raw),"run_id":RUN,
              "network":"regtest","commitment":COMMITMENT,"intent_sha256":INTENT_PIN,"peer_id":peer,
              "sequence":i,"previous_body_digest":head,"record_sha256":record_hash(raw)}
        if mutate: mutate(i,body)
        env=sign(peer,body);envelopes.append(env);head=body_head(env)
    return records,contexts,envelopes,head


def material():
    pins=json.loads((INTENT/"pins.json").read_bytes());assert pins.pop("commitment")==COMMITMENT
    return (INTENT/"intent.json").read_bytes(),u.read_admin(INTENT),pins


def verify(bridge,binaries,peer,indices,**overrides):
    records,contexts,envs,head=signed_sequence(peer,indices)
    args=dict(package=p.pack_exchange(records,envs),contexts=contexts,expected_peer=peer,expected_head=head,
              trust=trust(),trust_sha256=cv.sha(trust()))
    args.update(overrides)
    raw,admin,pins=material()
    return p.verify_exchange(**args,raw_intent=raw,commitment=COMMITMENT,bridge=bridge,admin=admin,binaries=binaries,**pins)


def both(bridge,binaries,a_indices,b_indices):
    ar,ac,ae,ah=signed_sequence("peer-a",a_indices)
    br,bc,be,bh=signed_sequence("peer-b",b_indices)
    raw,admin,pins=material()
    return p.reconcile(p.pack_exchange(ar,ae),ac,ah,p.pack_exchange(br,be),bc,bh,trust(),cv.sha(trust()),
                           raw,COMMITMENT,bridge,admin,binaries,**pins)


def test_honest_different_valid_inclusions_are_not_equivocation(bridge,binaries):
    result=both(bridge,binaries,[0,1,2],[0,1,2,None,3,4])
    assert result["status"]=="chain_view_divergence" and result["common_height"]==102
    a=result["a"]["journal"]["observations"][-1]
    b=result["b"]["journal"]["observations"][-1]
    assert a["candidates"][SECOND]["inclusion_verified"] and b["candidates"][SECOND]["inclusion_verified"]
    assert a["candidates"][SECOND]["anchor_block_hash"]!=b["candidates"][SECOND]["anchor_block_hash"]
    assert result["equivocation_detected"] is False
    assert result["local_reconciliation_required"] is True
    assert result["settlement_verified"] is False and result["global_non_equivocation_proven"] is False
    assert len(result["a"]["body_digests"])==3 and len(result["b"]["body_digests"])==6


def test_lag_and_outage_are_not_peer_violations(bridge,binaries):
    lag=both(bridge,binaries,[0,1],[0,1,2])
    assert lag["status"]=="chain_view_lag" and not lag["equivocation_detected"]
    outage=both(bridge,binaries,[0,1,2],[0,1,2,None])
    assert outage["status"]=="peer_view_unavailable" and not outage["equivocation_detected"]


def test_same_view_comparison_does_not_create_settlement(bridge,binaries):
    r=both(bridge,binaries,[0,1,2],[0,1,2])
    assert r["status"]=="common_chain_view" and not r["equivocation_detected"]
    assert not r["settlement_verified"] and not r["execution_authorized"]


def test_same_peer_conflicting_signed_sequence_is_evidence_not_chain_fork():
    _,_,first,_=signed_sequence("peer-a",[0,1,2])
    _,_,alternate,_=signed_sequence("peer-a",[0,1,3])
    assert json.loads(first[-1])["body"]["sequence"]==json.loads(alternate[-1])["body"]["sequence"]==3
    r=p.detect_equivocation(first[-1],alternate[-1],trust(),cv.sha(trust()))
    assert r["equivocation_detected"] is True and r["peer_id"]=="peer-a" and r["sequence"]==3
    assert r["first_body_digest"]!=r["second_body_digest"]
    assert r["bitcoin_reorg_proven"] is False


def test_different_peer_or_new_sequence_or_resigned_same_body_is_not_equivocation():
    _,_,a,_=signed_sequence("peer-a",[0,1,2,None,3,4])
    _,_,b,_=signed_sequence("peer-b",[0,1,3])
    for first,second in [(a[2],b[2]),(a[2],a[-1]),(a[2],sign("peer-a",json.loads(a[2])["body"]))]:
        r=p.detect_equivocation(first,second,trust(),cv.sha(trust()))
        assert r["equivocation_detected"] is False


@pytest.mark.parametrize("field,value",[
    ("peer_id","peer-b"),("run_id","ff"*32),("network","mainnet"),("commitment","ff"*32),
    ("trust_sha256","ab"*32),("sequence",2),("previous_body_digest","ff"*32),("record_sha256","ff"*32)
])
def test_correctly_resigned_wrong_scope_or_record_refused(bridge,binaries,field,value):
    def change(i,body):
        if i==1:body[field]=value
    r,c,e,h=signed_sequence("peer-a",[0,1],mutate=change)
    raw,admin,pins=material()
    with pytest.raises(cv.ViewRefused):
        p.verify_exchange(p.pack_exchange(r,e),c,"peer-a",h,trust(),cv.sha(trust()),raw,COMMITMENT,bridge,admin,binaries,**pins)


def test_rollback_and_pin_substitution_refuse(bridge,binaries):
    _,_,_,head=signed_sequence("peer-a",[0,1,2])
    with pytest.raises(cv.ViewRefused):
        verify(bridge,binaries,"peer-a",[0,1],expected_head=head)
    with pytest.raises(cv.ViewRefused):
        verify(bridge,binaries,"peer-a",[0,1],trust_sha256="00"*32)


def test_forged_equivocation_not_accepted():
    _,_,e,_=signed_sequence("peer-a",[0])
    bad=json.loads(e[0]);bad["body"]["record_sha256"]="ff"*32
    with pytest.raises(cv.ViewRefused):
        p.detect_equivocation(e[0],cv.canonical(bad),trust(),cv.sha(trust()))


def test_bidirectional_local_socket_framing_and_no_truncation():
    ar,_,ae,_=signed_sequence("peer-a",[0,1])
    br,_,be,_=signed_sequence("peer-b",[0,1,2])
    a=p.pack_exchange(ar,ae);b=p.pack_exchange(br,be)
    left,right=socket.socketpair()
    with left,right:
        for sender,receiver,data in ((left,right,a),(right,left,b)):
            thread=threading.Thread(target=lambda:sender.sendall(p.frame(data)),daemon=True)
            thread.start()
            assert p.read_frame(receiver,time.monotonic()+2)==data
            thread.join(timeout=2);assert not thread.is_alive()
        left.sendall(struct.pack(">I",99999999))
        with pytest.raises(cv.ViewRefused):
            p.read_frame(right,time.monotonic()+2)
    left,right=socket.socketpair()
    with left,right:
        left.sendall(struct.pack(">I",20)+b"x");left.shutdown(socket.SHUT_WR)
        with pytest.raises(cv.ViewRefused):
            p.read_frame(right,time.monotonic()+2)


def test_retained_peer_prefix_must_survive_even_if_new_head_is_valid(bridge,binaries):
    _,_,previous,old_head=signed_sequence("peer-a",[0,1,2])
    # Reorg is legal with a new sequence after the original signed prefix.
    result=verify(bridge,binaries,"peer-a",[0,1,2,None,3,4],
                  retained_sequence=3,retained_body_digest=old_head)
    assert result["retained_prefix_matched"] is True
    assert result["body_digests"][2]==body_head(previous[2])
    # This is a different valid v50E journal at the same peer sequence;
    # independently selecting its new head must not erase the retained one.
    with pytest.raises(cv.ViewRefused,match="ERR_PEER_RETAINED_PREFIX"):
        verify(bridge,binaries,"peer-a",[0,1,3,4],
               retained_sequence=3,retained_body_digest=old_head)


def test_same_tip_shallow_proof_asymmetry_is_not_equivocation(bridge,binaries):
    ar,ac,ae,ah=signed_sequence("peer-a",[0,1])
    br,bc,be,bh=signed_sequence("peer-b",[0,1])
    record=json.loads(br[-1])
    for cand in record["candidates"]:
        cand["inclusion"]=None
    br[-1]=cv.canonical(record)
    body=json.loads(be[-1])["body"]
    body["record_sha256"]=record_hash(br[-1])
    be[-1]=sign("peer-b",body);bh=body_head(be[-1])
    raw,admin,pins=material()
    result=p.reconcile(p.pack_exchange(ar,ae),ac,ah,p.pack_exchange(br,be),bc,bh,trust(),cv.sha(trust()),
                       raw,COMMITMENT,bridge,admin,binaries,**pins)
    assert result["status"]=="common_chain_view"
    assert result["proof_asymmetry"] is True and result["local_reconciliation_required"] is True
    assert result["equivocation_detected"] is False
    assert not result["a"]["journal"]["observations"][-1]["qualified_txids"]
    assert not result["b"]["journal"]["observations"][-1]["qualified_txids"]


def test_transmitted_bundle_verifies_without_preinstalled_history_material(bridge,binaries):
    records,contexts,envelopes,head=signed_sequence("peer-a",[0,1,2])
    exchange=p.pack_exchange(records,envelopes)
    raw,admin,pins=material()
    bundle=p.pack_evidence_bundle(exchange,raw,bridge,admin)
    # Receiver supplies only its own trust+retained pins, local verification
    # binaries and selected view context. All source evidence is transported.
    result=p.verify_evidence_bundle(bundle,contexts,"peer-a",head,trust(),cv.sha(trust()),
                                    COMMITMENT,binaries,**pins)
    assert result["source_material_replayed"] is True
    assert result["journal"]["observations"][-1]["qualified_commitment_count"]==1
    altered=json.loads(bundle)
    altered["bridge"]["trust_a"]=altered["bridge"]["trust_b"]
    with pytest.raises(cv.ViewRefused):
        p.verify_evidence_bundle(cv.canonical(altered),contexts,"peer-a",head,trust(),cv.sha(trust()),
                                 COMMITMENT,binaries,**pins)


def test_frame_must_finish_before_deadline(monkeypatch):
    class Frame:
        now = 1
        def gettimeout(self): return None
        def settimeout(self, timeout): self.timeout = timeout
        def recv(self, n):
            if n == 4:
                return struct.pack(">I", 1)
            self.now = 3
            return b"a"
    stream = Frame()
    monkeypatch.setattr(p.time, "monotonic", lambda: stream.now)
    with pytest.raises(cv.ViewRefused):
        p.read_frame(stream, 2)
    assert stream.timeout is None


def test_frame_deadline_must_be_finite():
    stream, other = socket.socketpair()
    with stream, other:
        with pytest.raises(cv.ViewRefused):
            p.read_frame(stream, float("inf"))
