"""V50D executable upstream commitment contract.
Exact public Bridge Pair/1 evidence is re-verified by released native tools;
the admin view uses the separately qualified synthetic 50C credentials.
"""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path

import pytest
from pilots.bridge.native import Binaries
from pilots.interchange import contract as wire
from pilots.bridge import contract as bc
from pilots.mainnet import chain_view as cv
from pilots.mainnet import upstream
from pilots.mainnet.tests import test_administration as adm

FIXTURE=Path(__file__).parent/"fixtures/bridge-pair-v49"
PAIR="a59d2f6f0511320ab715d3ccefa81706531c5214bafb730227160362ab8b6647"
AA="2bc198c44f19fa341ac91b1eea5f669d9b122cdc0d010a56c7c0cc8bf588c754"
BA="ce779bd11d8a87301df32a53328ec3009836210c6689772d199eef6ca3827c93"
A="0e4a987cf84fc686040405134c65768dac73c5624ea5a7919e63f23ae2f1a536"
B="7d7ea8a0a6c28c05de04735a934ef3d7d196472622b0745c8a729038ea17700e"
NAME_PINS={
    "a.cbor":"6f88608a20472b0fe04ab67f6f8abcfc2bd1a084e08dc2944dba6aeb986e2bda",
    "b.cbor":"7464a4493a40d668bb957819a7db56841c3064a37bbdd418e2b498ed310934c1",
    "enrollment.json":"828f5811b42943eb9ddbfec50079d6adbc2588180c880d531ce4b2746b8be67a",
    "approval-a.json":AA,"approval-b.json":BA,
    "pair.cbor":"f392dcbbb46ec591281b1d2df07e6d8860a56bd6c4ae55bdbf85f49619e1a2db",
    "stage-a.cbor":"36936c7dd3b617ce12b27ebd4987cee65bc2cd913e83d4dd857033d73d5177b6",
    "stage-b.cbor":"821802c19fa21c5dd383d62d720e8a5e8d34ca8ef352494153c9452a2eb1b828",
}

@pytest.fixture(scope="module")
def bridge():
    data={name:(FIXTURE/name).read_bytes() for name in NAME_PINS}
    assert {name:cv.sha(raw) for name,raw in data.items()}==NAME_PINS
    return upstream.BridgeMaterial(data["pair.cbor"],data["stage-a.cbor"],data["stage-b.cbor"],
        data["enrollment.json"],data["a.cbor"],data["b.cbor"],data["approval-a.json"],data["approval-b.json"])

@pytest.fixture(scope="module")
def binaries():
    names=("BRIDGE_CLOCK","BRIDGE_CLOCK_SHA256","BRIDGE_VERIFY","BRIDGE_VERIFY_SHA256")
    if not all(os.environ.get(n) for n in names):
        pytest.fail("V50D qualification requires independently pinned native clock and released verifier 1.3.0")
    return Binaries(*(os.environ[n] for n in names))

@pytest.fixture(scope="module")
def admin():
    return upstream.AdminMaterial(*adm.evidence())


def kwargs(admin):
    return dict(pair_digest=PAIR,a_approval_sha256=AA,b_approval_sha256=BA,
        enrollment_sha256=cv.sha(admin.enrollment),a_sha256=cv.sha(admin.a_observation),
        b_sha256=cv.sha(admin.b_observation),request_nonce=adm.NONCE,now=adm.NOW,max_age=60,
        minimum_tip_height=adm.HEIGHT,minimum_generation=1)


def build(bridge,admin,binaries,**pins):
    args=kwargs(admin);args.update(pins)
    return upstream.build_intent(bridge,admin,binaries,**args)


def test_genuine_pair_approval_heartbeat_and_admin_view_are_bound(bridge,admin,binaries):
    out=build(bridge,admin,binaries); intent=out["intent"]
    assert out["version"]=="ailee-mainnet-upstream-result/1"
    assert intent["version"]=="ailee-mainnet-upstream-intent/1"
    assert intent["network"]=="mainnet" and intent["genesis"]==cv.GENESIS
    assert intent["pair_digest"]==PAIR and intent["pair_manifest_sha256"]==NAME_PINS["pair.cbor"]
    assert intent["a"]["bridge_commitment"]==A and intent["b"]["bridge_commitment"]==B
    assert intent["a"]["stage_sha256"]==NAME_PINS["stage-a.cbor"]
    assert intent["b"]["stage_sha256"]==NAME_PINS["stage-b.cbor"]
    assert intent["a"]["approval_sha256"]==AA and intent["b"]["approval_sha256"]==BA
    assert intent["a"]["history_id"]!=intent["b"]["history_id"]
    assert intent["a"]["receipt_head_seq"]==intent["b"]["receipt_head_seq"]==8
    assert intent["a"]["receipt_head_digest"]!=intent["b"]["receipt_head_digest"]
    assert intent["a"]["execution_head"]!=intent["b"]["execution_head"]
    assert intent["a"]["witness_envelope_sha256"]!=intent["b"]["witness_envelope_sha256"]
    assert intent["heartbeat"]["mode"]=="SIMULATED" and intent["heartbeat"]["tick"]==50
    assert intent["view"]["tip_height"]==981744
    assert intent["view"]["enrollment_sha256"]==cv.sha(admin.enrollment)
    assert intent["view"]["a_proof_sha256"]==cv.sha(admin.a_proof)
    assert intent["view"]["b_proof_sha256"]==cv.sha(admin.b_proof)
    expected=hashlib.sha256(b"ailee-mainnet-upstream-intent-1/manifest\0"+cv.canonical(intent)).hexdigest()
    assert out["commitment"]==expected and out["op_return_script_hex"]=="6a20"+expected
    assert expected not in (A,B,PAIR)
    for f in ("mainnet_anchored","settlement_verified","transaction_created","broadcast_authorized",
              "signing_authorized","execution_authorized","real_independent_administration_verified"):
        assert out[f] is False
    assert out["qualification_only"] is True


def test_exact_retry_and_existing_intent_replay(bridge,admin,binaries):
    out=build(bridge,admin,binaries)
    assert build(bridge,admin,binaries,now=adm.NOW+1)==out
    assert upstream.verify_intent(cv.canonical(out["intent"]),out["commitment"],bridge,admin,binaries,
                                  **kwargs(admin))==out
    corrupt={**out["intent"],"network":"regtest"}
    with pytest.raises(cv.ViewRefused):
        upstream.verify_intent(cv.canonical(corrupt),out["commitment"],bridge,admin,binaries,**kwargs(admin))
    with pytest.raises(cv.ViewRefused):
        upstream.verify_intent(cv.canonical(out["intent"]),"11"*32,bridge,admin,binaries,**kwargs(admin))


@pytest.mark.parametrize("change",[
    {"pair_digest":"11"*32},{"a_approval_sha256":"11"*32},{"b_approval_sha256":AA},
    {"enrollment_sha256":"11"*32},{"request_nonce":"11"*32},{"now":adm.NOW+61},
    {"minimum_tip_height":adm.HEIGHT+1},{"minimum_generation":2},
])
def test_no_upstream_intent_without_independent_pins(bridge,admin,binaries,change):
    with pytest.raises(cv.ViewRefused):
        build(bridge,admin,binaries,**change)


@pytest.mark.parametrize("mutation",["swap_stage","swap_approval","swap_trust","bad_pair","changed_receipt",
                                     "changed_heartbeat","changed_history","bad_admin","missing_proof"])
def test_invalid_bridge_or_admin_evidence_cannot_construct(bridge,admin,binaries,mutation):
    if mutation=="swap_stage": bridge=replace(bridge,b_stage=bridge.a_stage)
    elif mutation=="swap_approval": bridge=replace(bridge,a_approval=bridge.b_approval)
    elif mutation=="swap_trust": bridge=replace(bridge,trust_a=bridge.trust_b)
    elif mutation=="bad_pair": bridge=replace(bridge,pair_manifest=bridge.pair_manifest[:-1])
    elif mutation in ("changed_receipt","changed_heartbeat","changed_history"):
        stage=wire.decode_strict_cbor(bridge.a_stage,max_bytes=bc.MAX_STAGE)
        other=wire.decode_strict_cbor(bridge.b_stage,max_bytes=bc.MAX_STAGE)
        if mutation=="changed_receipt": stage["chain"]=other["chain"]
        elif mutation=="changed_history": stage["package"]=other["package"]
        else: stage["clock"]=b"{}"
        bridge=replace(bridge,a_stage=wire.encode_strict_cbor(stage,max_bytes=bc.MAX_STAGE,max_array_items=0,max_map_entries=6))
    elif mutation=="bad_admin": admin=replace(admin,b_proof=admin.a_proof)
    else: admin=replace(admin,a_proof=b"")
    with pytest.raises(cv.ViewRefused):
        build(bridge,admin,binaries)


def test_repinning_modified_stage_does_not_bypass_authenticated_native_replay(bridge,admin,binaries):
    stage=wire.decode_strict_cbor(bridge.a_stage,max_bytes=bc.MAX_STAGE)
    other=wire.decode_strict_cbor(bridge.b_stage,max_bytes=bc.MAX_STAGE)
    stage["chain"]=other["chain"]
    mutated=wire.encode_strict_cbor(stage,max_bytes=bc.MAX_STAGE,max_array_items=0,max_map_entries=6)
    pair=wire.decode_strict_cbor(bridge.pair_manifest,max_bytes=bc.MAX_MANIFEST)
    pair["a"]["stage_sha256"]=cv.sha(mutated)
    encoded_pair=bc.encode(pair)
    replacement=replace(bridge,a_stage=mutated,pair_manifest=encoded_pair)
    independently_reselected=hashlib.sha256(b"ailee-bridge-pair-1/manifest\0"+encoded_pair).hexdigest()
    with pytest.raises(cv.ViewRefused,match="ERR_UPSTREAM_BRIDGE_REPLAY"):
        build(replacement,admin,binaries,pair_digest=independently_reselected)


def test_repinning_false_pair_metadata_does_not_replace_reconstructed_pair(bridge,admin,binaries):
    pair=wire.decode_strict_cbor(bridge.pair_manifest,max_bytes=bc.MAX_MANIFEST)
    pair["a"]["witness_key"]="ef"*32
    encoded_pair=bc.encode(pair)
    newly_selected=hashlib.sha256(b"ailee-bridge-pair-1/manifest\0"+encoded_pair).hexdigest()
    with pytest.raises(cv.ViewRefused,match="ERR_UPSTREAM_PAIR_REPLAY"):
        build(replace(bridge,pair_manifest=encoded_pair),admin,binaries,pair_digest=newly_selected)


def test_oversized_material_refused_before_any_native_verification(bridge,admin,binaries):
    with pytest.raises(cv.ViewRefused,match="ERR_UPSTREAM_SIZE"):
        build(replace(bridge,trust_a=b"x"*(wire.MAX_TRUST_BYTES+1)),admin,binaries)


def test_native_binary_pin_is_not_replaceable(bridge,admin,binaries):
    with pytest.raises(cv.ViewRefused):
        build(bridge,admin,replace(binaries,verifier_sha256="11"*32))


def test_cli_build_and_verify_reconstruct_same_commitment(tmp_path,bridge,admin,binaries):
    import subprocess
    import sys
    folder=tmp_path/"admin";folder.mkdir()
    for name,raw in zip(("enrollment.json","window.json","a.json","b.json","a-proof.json","b-proof.json"),
                      (admin.enrollment,admin.window,admin.a_observation,admin.b_observation,admin.a_proof,admin.b_proof)):
        (folder/name).write_bytes(raw)
    common=["--bridge-dir",str(FIXTURE),"--admin-dir",str(folder),
            "--clock",binaries.clock,"--clock-sha256",binaries.clock_sha256,
            "--verifier",binaries.verifier,"--verifier-sha256",binaries.verifier_sha256]
    for k,v in kwargs(admin).items(): common.extend(("--"+k.replace("_","-"),str(v)))
    prefix=[sys.executable,"-B","-m","pilots.mainnet.upstream"]
    env=dict(os.environ);env["PYTHONDONTWRITEBYTECODE"]="1"
    built=subprocess.run(prefix+["build"]+common,env=env,capture_output=True,check=True)
    out=json.loads(built.stdout)
    artifact=tmp_path/"intent.json";artifact.write_bytes(cv.canonical(out["intent"]))
    checked=subprocess.run(prefix+["verify"]+common+["--intent",str(artifact),"--commitment",out["commitment"]],
                           env=env,capture_output=True,check=True)
    assert checked.stdout==built.stdout and not built.stderr and not checked.stderr
    artifact.write_bytes(b"{}")
    refused=subprocess.run(prefix+["verify"]+common+["--intent",str(artifact),"--commitment",out["commitment"]],
                           env=env,capture_output=True)
    assert refused.returncode!=0 and not refused.stdout
    assert json.loads(refused.stderr)["broadcast_authorized"] is False


def test_frozen_public_qualification_intent_reverifies(bridge,binaries):
    root=FIXTURE.parent/"upstream-v50d"
    raw=(root/"intent.json").read_bytes()
    assert cv.sha(raw)=="09ab45247162108b149561da6572325a6f8cc9bda742e36c55adf39b8f6ee2a8"
    pins_raw=(root/"pins.json").read_bytes()
    assert cv.sha(pins_raw)=="983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99"
    pins=json.loads(pins_raw)
    expected=pins.pop("commitment")
    assert expected=="056c2b41da48b0ed6092cd2e0cdeb2152b1e119811ede6f9a52989693dc4a8e7"
    report=upstream.verify_intent(raw,expected,bridge,upstream.read_admin(root),binaries,**pins)
    assert report["op_return_script_hex"]=="6a20"+expected and not report["broadcast_authorized"]
