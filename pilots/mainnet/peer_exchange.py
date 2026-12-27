"""V50F signed, bounded peer exchange (transport-independent qualification).

Two peers can exchange independently replayable historical anchor records.
A difference in Bitcoin views is not a protocol violation. Only conflicting
valid signatures from the same enrolled peer at an immutable sequence are
evidence of equivocation. No listener, operational signing, chain selection,
settlement or execution authority is created here.
"""
from hashlib import sha256
import json
import socket
import struct
import time

from . import administration as ad,anchor_set as anchors,chain_view as cv,upstream as u

MAX_TRUST=4096
MAX_ENVELOPE=4096
MAX_EXCHANGE=5_000_000
SIGN_DOMAIN=b"ailee-mainnet-peer-observation-1/signature\0"
BODY_DOMAIN=b"ailee-mainnet-peer-observation-1/body\0"
TRUST_FIELDS={"version","run_id","network","commitment","intent_sha256","minimum_confirmations",
              "qualification_only","a","b"}
PEER_FIELDS={"peer_id","public_key"}
ENVELOPE_FIELDS={"version","body","signature"}
BODY_FIELDS={"version","trust_sha256","run_id","network","commitment","intent_sha256","peer_id",
             "sequence","previous_body_digest","record_sha256"}
PACKAGE_FIELDS={"version","records","envelopes"}


def need(ok,code):
    cv.require(ok,code)


def hash_body(body):
    return sha256(BODY_DOMAIN+cv.canonical(body)).hexdigest()


def load_trust(raw,pin):
    doc=cv.closed(raw,MAX_TRUST,TRUST_FIELDS)
    need(ad.digest_pin(pin) and cv.sha(raw)==pin,"ERR_PEER_TRUST_PIN")
    need(doc["version"]=="ailee-mainnet-peer-exchange-trust/1" and doc["network"] in ("regtest","mainnet")
         and ad.digest_pin(doc["run_id"]) and ad.digest_pin(doc["commitment"]) and ad.digest_pin(doc["intent_sha256"])
         and cv.strict_int(doc["minimum_confirmations"],3,16) and doc["qualification_only"] is True,
         "ERR_PEER_TRUST_SCOPE")
    keys={}
    for row in (doc["a"],doc["b"]):
        need(type(row) is dict and row.keys()==PEER_FIELDS and cv.source_id(row["peer_id"])
             and row["peer_id"] not in keys,"ERR_PEER_ID")
        keys[row["peer_id"]]=ad.public_key(row["public_key"])
    need(doc["a"]["public_key"]!=doc["b"]["public_key"],"ERR_PEER_KEY_REUSE")
    return doc,keys


def verify_statement(raw,trust_doc,keys,trust_pin):
    env=cv.closed(raw,MAX_ENVELOPE,ENVELOPE_FIELDS)
    need(env["version"]=="ailee-mainnet-peer-observation/1","ERR_PEER_VERSION")
    body=env["body"]
    need(type(body) is dict and body.keys()==BODY_FIELDS,"ERR_PEER_SCHEMA")
    peer=body["peer_id"]
    need(cv.source_id(peer) and peer in keys and body["version"]=="ailee-mainnet-peer-observation-body/1"
         and body["trust_sha256"]==trust_pin and body["run_id"]==trust_doc["run_id"]
         and body["network"]==trust_doc["network"] and body["commitment"]==trust_doc["commitment"]
         and body["intent_sha256"]==trust_doc["intent_sha256"]
         and cv.strict_int(body["sequence"],1,anchors.MAX_RECORDS)
         and cv.lower_hex(body["previous_body_digest"],64) and ad.digest_pin(body["record_sha256"]),
         "ERR_PEER_STATEMENT_SCOPE")
    # Stable body identity is deliberately independent of an ECDSA
    # signature's random nonce. Valid re-signing of identical facts is not
    # equivocation.
    ad.verify_sig(keys[peer],env["signature"],SIGN_DOMAIN,body)
    return body,hash_body(body)


def pack_exchange(records,envelopes):
    """Encode exact existing canonical bytes for two-way transport.
    This packaging function is not a verification verdict.
    """
    need(type(records) is list and type(envelopes) is list and
         1<=len(records)==len(envelopes)<=anchors.MAX_RECORDS,"ERR_PEER_INVENTORY")
    records=[cv.closed(raw,anchors.MAX_RECORD_BYTES,anchors.RECORD_FIELDS) for raw in records]
    envelopes=[cv.closed(raw,MAX_ENVELOPE,ENVELOPE_FIELDS) for raw in envelopes]
    packed=cv.canonical({"version":"ailee-mainnet-peer-exchange/1","records":records,"envelopes":envelopes})
    need(len(packed)<=MAX_EXCHANGE,"ERR_PEER_SIZE")
    return packed


def _unpack(package):
    doc=cv.closed(package,MAX_EXCHANGE,PACKAGE_FIELDS)
    need(doc["version"]=="ailee-mainnet-peer-exchange/1" and type(doc["records"]) is list
         and type(doc["envelopes"]) is list and 1<=len(doc["records"])==len(doc["envelopes"])<=anchors.MAX_RECORDS,
         "ERR_PEER_INVENTORY")
    # Re-canonicalization yields the exact signed and journal bytes after
    # canonical outer encoding; the receiver will then replay both chains.
    return [cv.canonical(r) for r in doc["records"]],[cv.canonical(e) for e in doc["envelopes"]]


def verify_exchange(package,contexts,expected_peer,expected_head,trust,trust_sha256,
                    raw_intent,commitment,bridge,admin,binaries,*,
                    retained_sequence=0,retained_body_digest="0"*64,**pins):
    request = u._IntentReplay(raw_intent, commitment, bridge, admin, binaries, pins)
    return _verify_exchange(package, contexts, expected_peer, expected_head, trust, trust_sha256,
                            request, retained_sequence, retained_body_digest)


def _verify_exchange(package, contexts, expected_peer, expected_head, trust, trust_sha256,
                     request, retained_sequence, retained_body_digest):
    doc,keys=load_trust(trust,trust_sha256)
    raw_intent, commitment = request.raw, request.commitment
    admin, pins = request.admin, request.pins
    need(type(raw_intent) is bytes and 0<len(raw_intent)<=u.MAX_INTENT
         and doc["intent_sha256"]==cv.sha(raw_intent) and doc["commitment"]==commitment
         and cv.source_id(expected_peer) and expected_peer in keys and ad.digest_pin(expected_head),
         "ERR_PEER_EXPECTED_SCOPE")
    records,envelopes=_unpack(package)
    need(type(contexts) is list and len(contexts)==len(records),"ERR_PEER_VIEW_INVENTORY")
    previous="0"*64;digests=[];signed=[]
    for i,(raw,env) in enumerate(zip(records,envelopes,strict=True),1):
        body,digest=verify_statement(env,doc,keys,trust_sha256)
        need(body["peer_id"]==expected_peer and body["sequence"]==i and body["previous_body_digest"]==previous
             and body["record_sha256"]==anchors.hash_domain(anchors.RECORD_DOMAIN,raw),
             "ERR_PEER_APPEND_ONLY")
        previous=digest;digests.append(digest);signed.append(body)
    need(previous==expected_head,"ERR_PEER_HEAD_PIN")
    # Receiver-retained prefix is independent of the latest advertised
    # head. A new signed head cannot silently replace previously seen facts.
    need(cv.strict_int(retained_sequence,0,len(digests)) and
         ((retained_sequence==0 and retained_body_digest=="0"*64) or
          (retained_sequence>0 and ad.digest_pin(retained_body_digest)
           and digests[retained_sequence-1]==retained_body_digest)), "ERR_PEER_RETAINED_PREFIX")
    # Same key must not be reused across exchange and observer administration
    # domains. The independently selected enrollment is verified again below.
    administration,_=ad.load_enrollment(admin.enrollment,pins["enrollment_sha256"],pins["now"],pins["minimum_generation"])
    admin_keys={administration[pid][role] for pid in ("a","b") for role in ad.KEY_FIELDS}
    need(not admin_keys.intersection((doc["a"]["public_key"],doc["b"]["public_key"])),"ERR_PEER_ADMIN_KEY_REUSE")
    # The signature endorses a journal record; it is not proof of Bitcoin
    # inclusion or independently replayed execution. Re-run the full owning
    # gate with receiver-selected view contexts, never adopt peer trust pins.
    result=anchors._replay_verified(records,contexts,signed[-1]["record_sha256"],doc["network"],
            doc["minimum_confirmations"],commitment,request.binaries,lambda: request.verified)
    return {"version":"ailee-mainnet-peer-exchange-result/1","peer_id":expected_peer,
            "head_body_digest":previous,"body_digests":digests,"journal":result,
            "exchange_sha256":cv.sha(package),"signature_chain_verified":True,"journal_replayed":True,
            "retained_sequence":retained_sequence,"retained_body_digest":retained_body_digest,
            "retained_prefix_matched":True,
            "qualification_only":True,"live_peer_transport_verified":False,
            "global_non_equivocation_proven":False,"settlement_verified":False,"execution_authorized":False}


def detect_equivocation(first,second,trust,trust_sha256):
    doc,keys=load_trust(trust,trust_sha256)
    a,ah=verify_statement(first,doc,keys,trust_sha256)
    b,bh=verify_statement(second,doc,keys,trust_sha256)
    conflict=a["peer_id"]==b["peer_id"] and a["sequence"]==b["sequence"] and ah!=bh
    return {"version":"ailee-mainnet-peer-equivocation-result/1","equivocation_detected":conflict,
            "peer_id":a["peer_id"] if conflict else None,"sequence":a["sequence"] if conflict else None,
            "first_body_digest":ah,"second_body_digest":bh,
            "first_signed_sha256":cv.sha(first),"second_signed_sha256":cv.sha(second),
            "first_signed_envelope":json.loads(first) if conflict else None,
            "second_signed_envelope":json.loads(second) if conflict else None,
            "bitcoin_reorg_proven":False,"journal_inclusion_verified":False,
            "operational_authority":False,"settlement_verified":False}


def reconcile(a_package,a_contexts,a_head,b_package,b_contexts,b_head,trust,trust_sha256,
              raw_intent,commitment,bridge,admin,binaries,*,
              a_retained_sequence=0,a_retained_body_digest="0"*64,
              b_retained_sequence=0,b_retained_body_digest="0"*64,**pins):
    request = u._IntentReplay(raw_intent, commitment, bridge, admin, binaries, pins)
    return _reconcile(a_package, a_contexts, a_head, b_package, b_contexts, b_head, trust, trust_sha256,
                      request, a_retained_sequence, a_retained_body_digest,
                      b_retained_sequence, b_retained_body_digest)


def _reconcile(a_package, a_contexts, a_head, b_package, b_contexts, b_head, trust, trust_sha256,
               request, a_retained_sequence=0, a_retained_body_digest="0"*64,
               b_retained_sequence=0, b_retained_body_digest="0"*64):
    doc,_=load_trust(trust,trust_sha256)
    a=_verify_exchange(a_package,a_contexts,doc["a"]["peer_id"],a_head,trust,trust_sha256,
                       request,a_retained_sequence,a_retained_body_digest)
    b=_verify_exchange(b_package,b_contexts,doc["b"]["peer_id"],b_head,trust,trust_sha256,
                       request,b_retained_sequence,b_retained_body_digest)
    va=anchors._snapshot(a_contexts[-1]);vb=anchors._snapshot(b_contexts[-1])
    common=None
    if va is None or vb is None:
        status="peer_view_unavailable"
    elif (va.tip_height,va.tip_hash)==(vb.tip_height,vb.tip_hash):
        status="common_chain_view";common=va.tip_height
    else:
        ha,hb=va.hashes,vb.hashes
        overlap=set(ha)&set(hb)
        same={h for h in overlap if ha[h]==hb[h]}
        if not same:
            status="chain_view_unresolved"
        else:
            common=max(same)
            # Distinct pinned heights or forks are compared without selecting
            # a best chain, inferring malice, or erasing historical evidence.
            if not all(h in same for h in overlap if h<=common):
                status="chain_view_unresolved"
            elif same==overlap:
                status="chain_view_lag"
            else:
                status="chain_view_divergence"
    # Shallow but valid inclusion differs from absent/unknown evidence even
    # when neither peer meets the confirmation floor.
    def inclusion_view(result):
        last=result["journal"]["observations"][-1]
        return {tx:(v["anchor_block_hash"],v["anchor_height"],v["confirmations"])
                for tx,v in last["candidates"].items() if v["inclusion_verified"]}
    asymmetric=inclusion_view(a)!=inclusion_view(b)
    return {"version":"ailee-mainnet-peer-reconciliation-result/1","status":status,
            "a":a,"b":b,"common_height":common,"qualification_only":True,
            "equivocation_detected":False,"global_non_equivocation_proven":False,
            "proof_asymmetry":asymmetric,"local_reconciliation_required":status!="common_chain_view" or asymmetric,
            "settlement_verified":False,"bitcoin_finality_verified":False,"execution_authorized":False,
            "broadcast_authorized":False,"real_independent_administration_verified":False}


def frame(package):
    need(type(package) is bytes and 0<len(package)<=MAX_EXCHANGE,"ERR_PEER_FRAME_SIZE")
    return struct.pack(">I",len(package))+package


def read_frame(sock,deadline):
    """One bounded length-prefixed frame on an already supplied socket.
    No connect/listen, no authentication bypass; the receiver MUST verify
    the signed package. A finite caller deadline bounds slow/truncated I/O.
    """
    now = time.monotonic()
    need(type(deadline) in (int, float) and now < deadline <= now + 60, "ERR_PEER_FRAME_TIMEOUT")
    previous=sock.gettimeout()
    def read_exact(n):
        out=bytearray()
        while len(out)<n:
            left=deadline-time.monotonic()
            need(left>0,"ERR_PEER_FRAME_TIMEOUT")
            sock.settimeout(left)
            try:
                raw=sock.recv(min(65536,n-len(out)))
            except (TimeoutError,OSError):
                raise cv.ViewRefused("ERR_PEER_FRAME_IO") from None
            need(bool(raw),"ERR_PEER_FRAME_TRUNCATED")
            out.extend(raw)
        return bytes(out)
    try:
        n=struct.unpack(">I",read_exact(4))[0]
        need(0<n<=MAX_EXCHANGE,"ERR_PEER_FRAME_SIZE")
        package = read_exact(n)
        need(time.monotonic() < deadline, "ERR_PEER_FRAME_TIMEOUT")
        return package
    finally:
        try:sock.settimeout(previous)
        except OSError:pass




BUNDLE_FIELDS={"version","exchange","intent","bridge","admin"}
BRIDGE_LIMITS={"pair_manifest":4096,"a_stage":409600,"b_stage":409600,"enrollment":32768,
               "trust_a":1024,"trust_b":1024,"a_approval":4096,"b_approval":4096}
ADMIN_LIMITS={"enrollment":ad.MAX_ENROLLMENT,"window":cv.MAX_WINDOW_BYTES,
              "a_observation":cv.MAX_OBSERVATION_BYTES,"b_observation":cv.MAX_OBSERVATION_BYTES,
              "a_proof":ad.MAX_PROOF,"b_proof":ad.MAX_PROOF}


def _hex_material(material,kind,limits):
    need(type(material) is kind,"ERR_PEER_BUNDLE_MATERIAL")
    output={}
    for name,limit in limits.items():
        raw=getattr(material,name)
        need(type(raw) is bytes and 0<len(raw)<=limit,"ERR_PEER_BUNDLE_SIZE")
        output[name]=raw.hex()
    return output


def _unhex_material(obj,kind,limits):
    need(type(obj) is dict and obj.keys()==limits.keys(),"ERR_PEER_BUNDLE_SCHEMA")
    d={}
    for name,limit in limits.items():
        raw=obj[name]
        need(type(raw) is str and 2<=len(raw)<=limit*2 and len(raw)%2==0 and cv.lower_hex(raw,len(raw)),
             "ERR_PEER_BUNDLE_MATERIAL")
        d[name]=bytes.fromhex(raw)
    return kind(**d)


def pack_evidence_bundle(exchange,raw_intent,bridge,admin):
    """Transport only public source material and claims, never trust policy.

    Independent receiver pins, native binaries and selected view contexts
    are deliberately not serialized into the bundle.
    """
    records,envelopes=_unpack(exchange)
    need(type(raw_intent) is bytes and 0<len(raw_intent)<=u.MAX_INTENT,"ERR_PEER_BUNDLE_SIZE")
    bundle=cv.canonical({"version":"ailee-mainnet-peer-evidence-bundle/1",
        "exchange":json.loads(pack_exchange(records,envelopes)),"intent":raw_intent.hex(),
        "bridge":_hex_material(bridge,u.BridgeMaterial,BRIDGE_LIMITS),
        "admin":_hex_material(admin,u.AdminMaterial,ADMIN_LIMITS)})
    need(len(bundle)<=MAX_EXCHANGE,"ERR_PEER_BUNDLE_SIZE")
    return bundle


def verify_evidence_bundle(bundle,contexts,expected_peer,expected_head,trust,trust_sha256,
                           expected_commitment,binaries,**pins):
    doc=cv.closed(bundle,MAX_EXCHANGE,BUNDLE_FIELDS)
    need(doc["version"]=="ailee-mainnet-peer-evidence-bundle/1","ERR_PEER_BUNDLE_SCHEMA")
    raw=doc["intent"]
    need(type(raw) is str and 2<=len(raw)<=u.MAX_INTENT*2 and len(raw)%2==0 and cv.lower_hex(raw,len(raw)),
         "ERR_PEER_BUNDLE_MATERIAL")
    bridge=_unhex_material(doc["bridge"],u.BridgeMaterial,BRIDGE_LIMITS)
    admin=_unhex_material(doc["admin"],u.AdminMaterial,ADMIN_LIMITS)
    result=verify_exchange(cv.canonical(doc["exchange"]),contexts,expected_peer,expected_head,trust,trust_sha256,
                           bytes.fromhex(raw),expected_commitment,bridge,admin,binaries,**pins)
    return {**result,"bundle_sha256":cv.sha(bundle),"source_material_replayed":True}
