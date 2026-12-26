"""V50C: authenticated node-administration evidence gate.

Separate registrar endorsements, node and administrator signatures, and
verifier-retained enrollment/observation digests bind a chain view to enrolled
roles. Cryptography does not establish who physically controls machines or
whether named domains really are independently administered. No network,
signing, transaction or operational authority is implemented here.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from . import chain_view as cv

ORDER=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
MAX_ENROLLMENT=8192
MAX_PROOF=4096
MAX_ENROLLMENT_AGE=31*24*60*60
ENVELOPE_FIELDS={"version","body","a_registrar_signature","b_registrar_signature"}
ENROLLMENT_FIELDS={"version","network","genesis","profile","generation","valid_from","valid_until","a","b"}
NODE_FIELDS={"source_id","node_id","admin_id","registrar_id","host_id","credential_domain","restore_domain",
             "node_key","admin_key","registrar_key","node_spki_sha256","administration_evidence_sha256"}
PROOF_FIELDS={"version","body","node_signature","admin_signature"}
PROOF_BODY_FIELDS={"version","network","genesis","enrollment_sha256","generation","source_id","node_id","admin_id",
                   "request_nonce","issued_at","observation_sha256","window_sha256"}
LABEL_FIELDS=("source_id","node_id","admin_id","registrar_id","host_id","credential_domain","restore_domain")
KEY_FIELDS=("node_key","admin_key","registrar_key")
HASH_FIELDS=("node_spki_sha256","administration_evidence_sha256")
PUBLIC_EXPLORERS={"blockstream-public","mempool-public"}


def need(ok, code):
    cv.require(ok,code)


def object_fields(obj, fields):
    need(type(obj) is dict and obj.keys()==fields,"ERR_ADMIN_SCHEMA")


def digest_pin(value):
    return cv.lower_hex(value,64) and value!="0"*64


def public_key(value):
    # Canonical SEC1 compressed prime-order P-256 points: library checks the
    # curve, and compressed byte equality eliminates alternate encodings.
    need(cv.lower_hex(value,66) and value[:2] in {"02","03"},"ERR_ADMIN_KEY")
    try:
        raw=bytes.fromhex(value)
        key=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),raw)
        need(key.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.CompressedPoint)==raw,
             "ERR_ADMIN_KEY")
        return key
    except ValueError:
        raise cv.ViewRefused("ERR_ADMIN_KEY") from None


def verify_sig(key, signature, domain, body):
    # One fixed 64-byte (r,s) encoding and low-S eliminate signature
    # serialization malleability. All signed domains are role-separated.
    need(cv.lower_hex(signature,128),"ERR_ADMIN_SIGNATURE")
    raw=bytes.fromhex(signature)
    r,s=int.from_bytes(raw[:32],"big"),int.from_bytes(raw[32:],"big")
    need(1<=r<ORDER and 1<=s<=ORDER//2,"ERR_ADMIN_SIGNATURE")
    try:
        key.verify(utils.encode_dss_signature(r,s),domain+cv.canonical(body),ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature,ValueError):
        raise cv.ViewRefused("ERR_ADMIN_SIGNATURE") from None


def load_enrollment(raw,pin,now,minimum_generation):
    env=cv.closed(raw,MAX_ENROLLMENT,ENVELOPE_FIELDS)
    need(digest_pin(pin) and cv.sha(raw)==pin,"ERR_ADMIN_ENROLLMENT_PIN")
    need(env["version"]=="ailee-mainnet-admin-enrollment/1","ERR_ADMIN_VERSION")
    body=env["body"]
    object_fields(body,ENROLLMENT_FIELDS)
    need(body["version"]=="ailee-mainnet-admin-enrollment-body/1" and body["network"]=="mainnet"
        and body["genesis"]==cv.GENESIS and body["profile"] in ("synthetic_qualification","operator_enrolled"),
        "ERR_ADMIN_SCOPE")
    need(cv.strict_int(minimum_generation,1,(1<<63)-1) and
         cv.strict_int(body["generation"],minimum_generation,(1<<63)-1),"ERR_ADMIN_GENERATION")
    start,end=body["valid_from"],body["valid_until"]
    need(cv.strict_int(start,0,now) and cv.strict_int(end,now,(1<<63)-1)
         and 0<end-start<=MAX_ENROLLMENT_AGE,"ERR_ADMIN_ENROLLMENT_TIME")
    keys={}
    labels=[]
    hashes_by_role={f:[] for f in HASH_FIELDS}
    key_bytes=[]
    for p in ("a","b"):
        row=body[p]
        object_fields(row,NODE_FIELDS)
        need(all(cv.source_id(row[f]) for f in LABEL_FIELDS),"ERR_ADMIN_LABEL")
        need(row["source_id"] not in PUBLIC_EXPLORERS,"ERR_ADMIN_PUBLIC_SOURCE")
        labels.extend(row[f] for f in LABEL_FIELDS)
        for f in HASH_FIELDS:
            need(digest_pin(row[f]),"ERR_ADMIN_EVIDENCE_PIN")
            hashes_by_role[f].append(row[f])
        for f in KEY_FIELDS:
            keys[p,f]=public_key(row[f])
            key_bytes.append(row[f])
    need(len(set(labels))==len(labels) and len(set(key_bytes))==len(key_bytes)
         and all(len(set(v))==2 for v in hashes_by_role.values()),"ERR_ADMIN_SHARED_AUTHORITY")
    verify_sig(keys["a","registrar_key"],env["a_registrar_signature"],
               b"ailee-mainnet-admin-enrollment-1/registrar-a\0",body)
    verify_sig(keys["b","registrar_key"],env["b_registrar_signature"],
               b"ailee-mainnet-admin-enrollment-1/registrar-b\0",body)
    return body,keys


def verify_proof(raw,p,row,keys,enrollment,pin,obs_sha,window_sha,nonce,now,max_age,observed_at):
    env=cv.closed(raw,MAX_PROOF,PROOF_FIELDS)
    need(env["version"]=="ailee-mainnet-admin-proof/1","ERR_ADMIN_VERSION")
    body=env["body"]
    object_fields(body,PROOF_BODY_FIELDS)
    need(body["version"]=="ailee-mainnet-admin-proof-body/1" and body["network"]=="mainnet"
         and body["genesis"]==cv.GENESIS and body["enrollment_sha256"]==pin
         and cv.strict_int(body["generation"],enrollment["generation"],enrollment["generation"])
         and body["source_id"]==row["source_id"] and body["node_id"]==row["node_id"]
         and body["admin_id"]==row["admin_id"] and body["request_nonce"]==nonce
         and body["observation_sha256"]==obs_sha and body["window_sha256"]==window_sha,
         "ERR_ADMIN_PROOF_SCOPE")
    need(cv.strict_int(body["issued_at"],max(0,now-max_age,observed_at,enrollment["valid_from"]),
                       min(now,enrollment["valid_until"])),"ERR_ADMIN_PROOF_TIME")
    verify_sig(keys[p,"node_key"],env["node_signature"],b"ailee-mainnet-admin-proof-1/node\0",body)
    verify_sig(keys[p,"admin_key"],env["admin_signature"],b"ailee-mainnet-admin-proof-1/admin\0",body)
    return {"source_id":row["source_id"],"node_id":row["node_id"],"admin_id":row["admin_id"],
            "registrar_id":row["registrar_id"],"host_id":row["host_id"],
            "credential_domain":row["credential_domain"],"restore_domain":row["restore_domain"],
            "node_spki_sha256":row["node_spki_sha256"],
            "administration_evidence_sha256":row["administration_evidence_sha256"],
            "proof_sha256":cv.sha(raw),"issued_at":body["issued_at"]}


def verify_admin_view(enrollment_raw,window_raw,a_raw,b_raw,a_proof_raw,b_proof_raw,*,
                      enrollment_sha256,a_sha256,b_sha256,request_nonce,now,max_age,
                      minimum_tip_height,minimum_generation):
    need(cv.strict_int(now,0,(1<<63)-1) and cv.strict_int(max_age,1,300),"ERR_ADMIN_POLICY")
    enrollment,keys=load_enrollment(enrollment_raw,enrollment_sha256,now,minimum_generation)
    a,b=enrollment["a"],enrollment["b"]
    # The caller, not an attestation, selects all observation pins, challenge,
    # height floor and time policy. Public observer results alone cannot pass.
    view=cv.verify_view(window_raw,a_raw,b_raw,a_source=a["source_id"],a_sha256=a_sha256,
                        b_source=b["source_id"],b_sha256=b_sha256,request_nonce=request_nonce,
                        now=now,max_age=max_age,minimum_tip_height=minimum_tip_height)
    need(all(enrollment["valid_from"] <= source["observed_at"] <= enrollment["valid_until"]
             for source in view["sources"]), "ERR_ADMIN_OBSERVATION_TIME")
    window_sha=cv.sha(window_raw)
    aa=verify_proof(a_proof_raw,"a",a,keys,enrollment,enrollment_sha256,a_sha256,window_sha,
                    request_nonce,now,max_age,view["sources"][0]["observed_at"])
    bb=verify_proof(b_proof_raw,"b",b,keys,enrollment,enrollment_sha256,b_sha256,window_sha,
                    request_nonce,now,max_age,view["sources"][1]["observed_at"])
    return {"version":"ailee-mainnet-admin-view-result/1","status":"authenticated_admin_bound_view",
            "enrollment_sha256":enrollment_sha256,"generation":enrollment["generation"],
            "profile":enrollment["profile"],"qualification_only":enrollment["profile"]=="synthetic_qualification",
            "registrar_signatures_verified":True,"node_key_control_verified":True,"admin_key_control_verified":True,
            "declared_separation_fields_distinct":True,"a":aa,"b":bb,"view":view,
            "real_independent_administration_verified":False,"live_tls_identity_verified":False,
            "physical_host_control_verified":False,"freshness_independently_verified":False,
            "full_consensus_verified":False,"settlement_verified":False,"execution_authorized":False,
            "signing_authorized":False,"bitcoin_finality_verified":False,"global_non_equivocation":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ("enrollment","header-window","a-observation","b-observation","a-proof","b-proof"):
        p.add_argument("--"+name,type=Path,required=True)
    for name in ("enrollment-sha256","a-sha256","b-sha256","request-nonce"):
        p.add_argument("--"+name,required=True)
    for name in ("now","max-age","minimum-tip-height","minimum-generation"):
        p.add_argument("--"+name,type=int,required=True)
    a=p.parse_args(argv)
    try:
        report=verify_admin_view(cv.read_bounded(a.enrollment,MAX_ENROLLMENT),
            cv.read_bounded(a.header_window,cv.MAX_WINDOW_BYTES),cv.read_bounded(a.a_observation,cv.MAX_OBSERVATION_BYTES),
            cv.read_bounded(a.b_observation,cv.MAX_OBSERVATION_BYTES),cv.read_bounded(a.a_proof,MAX_PROOF),
            cv.read_bounded(a.b_proof,MAX_PROOF),enrollment_sha256=a.enrollment_sha256,
            a_sha256=a.a_sha256,b_sha256=a.b_sha256,request_nonce=a.request_nonce,now=a.now,max_age=a.max_age,
            minimum_tip_height=a.minimum_tip_height,minimum_generation=a.minimum_generation)
        print(cv.canonical(report).decode("ascii"))
    except cv.ViewRefused as exc:
        print(cv.canonical({"error":str(exc),"execution_authorized":False,"settlement_verified":False}).decode("ascii"),
              file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    sys.exit(main())
