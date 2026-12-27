"""V50C executable node-administration contract with distinct synthetic keys.

Uses real public mainnet header bytes, but generated test node/admin/registrar
keys and renamed observation records. No real administrator is qualified here.
"""
import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pilots.mainnet import chain_view as cv
from pilots.mainnet.administration import verify_admin_view

ORDER=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
CAPTURE=Path(__file__).parent/"fixtures/public-mainnet-981744.json"
NOW=1798322943
NONCE="cd"*32
HEIGHT=981744
KEYS={role:ec.derive_private_key(i,ec.SECP256R1()) for i,role in enumerate(
    ("a_node","a_admin","a_registrar","b_node","b_admin","b_registrar"),1)}


def public(role):
    return KEYS[role].public_key().public_bytes(serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint).hex()


def sign(role, domain, body):
    r,s=utils.decode_dss_signature(KEYS[role].sign(domain+cv.canonical(body),ec.ECDSA(hashes.SHA256())))
    return (r.to_bytes(32,"big")+min(s,ORDER-s).to_bytes(32,"big")).hex()


def enrollment_body():
    fields={}
    for i,p in enumerate(("a","b"),1):
        fields[p]={"source_id":f"enrolled-{p}", "node_id":f"node-{p}", "admin_id":f"admin-{p}",
                   "registrar_id":f"registrar-{p}", "host_id":f"host-{p}",
                   "credential_domain":f"credentials-{p}","restore_domain":f"restore-{p}",
                   "node_key":public(p+"_node"),"admin_key":public(p+"_admin"),
                   "registrar_key":public(p+"_registrar"),
                   "node_spki_sha256":f"{i:02x}"*32,"administration_evidence_sha256":f"{i+2:02x}"*32}
    return {"version":"ailee-mainnet-admin-enrollment-body/1","network":"mainnet","genesis":cv.GENESIS,
            "profile":"synthetic_qualification","generation":1,"valid_from":NOW-100,"valid_until":NOW+100,**fields}


def enrollment(body):
    return {"version":"ailee-mainnet-admin-enrollment/1","body":body,
            "a_registrar_signature":sign("a_registrar",b"ailee-mainnet-admin-enrollment-1/registrar-a\0",body),
            "b_registrar_signature":sign("b_registrar",b"ailee-mainnet-admin-enrollment-1/registrar-b\0",body)}


def proof(body,p):
    return {"version":"ailee-mainnet-admin-proof/1","body":body,
            "node_signature":sign(p+"_node",b"ailee-mainnet-admin-proof-1/node\0",body),
            "admin_signature":sign(p+"_admin",b"ailee-mainnet-admin-proof-1/admin\0",body)}


def evidence(body=None, mutate_proof=None):
    body=enrollment_body() if body is None else body
    en=enrollment(body); er=cv.canonical(en); pin=cv.sha(er)
    captured=json.loads(CAPTURE.read_bytes())["evidence"]
    window=cv.canonical(captured["window"])
    obs,proofs={},{}
    for p in ("a","b"):
        o={**captured[p],"source_id":body[p]["source_id"],"request_nonce":NONCE,"observed_at":NOW-1}
        obs[p]=cv.canonical(o)
        pb={"version":"ailee-mainnet-admin-proof-body/1","network":"mainnet","genesis":cv.GENESIS,
            "enrollment_sha256":pin,"generation":body["generation"],"source_id":body[p]["source_id"],
            "node_id":body[p]["node_id"],"admin_id":body[p]["admin_id"],"request_nonce":NONCE,
            "issued_at":NOW,"observation_sha256":cv.sha(obs[p]),"window_sha256":cv.sha(window)}
        if mutate_proof:
            mutate_proof(p,pb)
        proofs[p]=cv.canonical(proof(pb,p))
    return [er,window,obs["a"],obs["b"],proofs["a"],proofs["b"]]


def call(parts=None,**overrides):
    parts=evidence() if parts is None else parts
    kw=dict(enrollment_sha256=cv.sha(parts[0]),a_sha256=cv.sha(parts[2]),b_sha256=cv.sha(parts[3]),
            request_nonce=NONCE,now=NOW,max_age=60,minimum_tip_height=HEIGHT,minimum_generation=1)
    kw.update(overrides)
    return verify_admin_view(*parts,**kw)


def test_distinct_keys_review_and_fresh_admin_node_proofs():
    out=call()
    assert out["status"]=="authenticated_admin_bound_view"
    assert out["view"]["tip_height"]==HEIGHT
    assert out["registrar_signatures_verified"] is True
    assert out["node_key_control_verified"] is True and out["admin_key_control_verified"] is True
    assert out["declared_separation_fields_distinct"] is True
    assert out["qualification_only"] is True
    for key in ("real_independent_administration_verified","live_tls_identity_verified",
                "settlement_verified","full_consensus_verified","execution_authorized",
                "signing_authorized","bitcoin_finality_verified"):
        assert out[key] is False


@pytest.mark.parametrize("field",["source_id","node_id","admin_id","registrar_id","host_id","credential_domain",
                                  "restore_domain","node_key","admin_key","registrar_key","node_spki_sha256",
                                  "administration_evidence_sha256"])
def test_even_validly_resigned_shared_identity_or_domain_refused(field):
    b=enrollment_body()
    b["b"][field]=b["a"][field]
    with pytest.raises(cv.ViewRefused):
        call(evidence(b))


@pytest.mark.parametrize("field,value",[
    ("request_nonce","ab"*32),("observation_sha256","11"*32),("window_sha256","11"*32),
    ("enrollment_sha256","11"*32),("issued_at",NOW+1),("issued_at",NOW-61),
    ("source_id","enrolled-b"),("node_id","node-b"),("admin_id","admin-b"),
    ("generation",2),("network","regtest"),
])
def test_resigned_wrong_scope_challenge_or_time_refused(field,value):
    def change(p,pb):
        if p=="a": pb[field]=value
    with pytest.raises(cv.ViewRefused):
        call(evidence(mutate_proof=change))


@pytest.mark.parametrize("override",[
    {"enrollment_sha256":"00"*32},{"a_sha256":"00"*32},{"b_sha256":"00"*32},
    {"request_nonce":"ab"*32},{"minimum_generation":2},{"now":NOW+101},
])
def test_independent_trust_policy_required(override):
    with pytest.raises(cv.ViewRefused):
        call(**override)


def test_role_substitution_and_signature_malleability_refused():
    parts=evidence()
    p=json.loads(parts[4]); p["node_signature"]=p["admin_signature"]
    parts[4]=cv.canonical(p)
    with pytest.raises(cv.ViewRefused):
        call(parts)
    parts=evidence()
    p=json.loads(parts[4]); sig=bytes.fromhex(p["admin_signature"]); s=int.from_bytes(sig[32:],"big")
    p["admin_signature"]=(sig[:32]+(ORDER-s).to_bytes(32,"big")).hex()
    parts[4]=cv.canonical(p)
    with pytest.raises(cv.ViewRefused):
        call(parts)


def test_weak_invalid_node_point_and_cross_role_key_reuse_refused():
    for key in ("02"+"00"*32,public("a_admin"),public("b_registrar")):
        b=enrollment_body(); b["a"]["node_key"]=key
        with pytest.raises(cv.ViewRefused):
            call(evidence(b))


def test_public_explorer_report_cannot_qualify_as_administered_node():
    parts=evidence()
    public=json.loads(CAPTURE.read_bytes())["evidence"]
    parts[2]=cv.canonical(public["a"])
    parts[3]=cv.canonical(public["b"])
    with pytest.raises(cv.ViewRefused):
        call(parts)
    b=enrollment_body(); b["a"]["source_id"]="blockstream-public"
    with pytest.raises(cv.ViewRefused):
        call(evidence(b))


def test_unknown_fields_and_duplicate_keys_rejected():
    parts=evidence()
    parts[4]=b'{"version":"ailee-mainnet-admin-proof/1",'+parts[4][1:]
    with pytest.raises(cv.ViewRefused):
        call(parts)
    b=enrollment_body(); b["declared_independence"]=True
    with pytest.raises(cv.ViewRefused):
        call(evidence(b))


def test_observed_view_must_be_inside_enrollment_validity():
    b=enrollment_body()
    b["valid_from"]=NOW
    with pytest.raises(cv.ViewRefused):
        call(evidence(b))


def test_validly_signed_operator_profile_is_still_not_independent_host_proof():
    b=enrollment_body()
    b["profile"]="operator_enrolled"
    result=call(evidence(b))
    assert result["qualification_only"] is False
    assert result["real_independent_administration_verified"] is False
    assert result["physical_host_control_verified"] is False
    assert result["live_tls_identity_verified"] is False


def test_registrar_signatures_must_both_match_exact_enrollment():
    parts=evidence()
    raw=json.loads(parts[0])
    raw["a_registrar_signature"]=raw["b_registrar_signature"]
    parts[0]=cv.canonical(raw)
    # Rebind all dependent PoPs to the altered enrollment: the registrar
    # endorsement itself, not just an old proof digest, must reject.
    pin=cv.sha(parts[0])
    for i,p in ((4,"a"),(5,"b")):
        pb=json.loads(parts[i])["body"]
        pb["enrollment_sha256"]=pin
        parts[i]=cv.canonical(proof(pb,p))
    with pytest.raises(cv.ViewRefused,match="ERR_ADMIN_SIGNATURE"):
        call(parts)


def test_administration_cli_success_and_missing_pin_or_corruption(tmp_path):
    import subprocess
    import sys
    parts=evidence()
    names=("enrollment","header-window","a-observation","b-observation","a-proof","b-proof")
    args=[sys.executable,"-B","-m","pilots.mainnet.administration"]
    for name,raw in zip(names,parts):
        path=tmp_path/(name+".json"); path.write_bytes(raw); args.extend(("--"+name,str(path)))
    args.extend(("--enrollment-sha256",cv.sha(parts[0]),"--a-sha256",cv.sha(parts[2]),
                 "--b-sha256",cv.sha(parts[3]),"--request-nonce",NONCE,"--now",str(NOW),
                 "--max-age","60","--minimum-tip-height",str(HEIGHT),"--minimum-generation","1"))
    good=subprocess.run(args,env={},capture_output=True,check=True)
    assert not good.stderr and json.loads(good.stdout)["admin_key_control_verified"]
    (tmp_path/"b-proof.json").write_bytes(b"{}")
    bad=subprocess.run(args,env={},capture_output=True)
    assert bad.returncode!=0 and not bad.stdout
    assert json.loads(bad.stderr)["execution_authorized"] is False
