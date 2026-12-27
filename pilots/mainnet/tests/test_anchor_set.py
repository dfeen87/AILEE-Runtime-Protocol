"""V50E contract using an actual disposable Bitcoin Core RBF/reorg sequence."""
import hashlib
import json
from pathlib import Path
import pytest

from pilots.mainnet import chain_view as cv, upstream as u, anchor_set as s
from pilots.mainnet.tests.test_upstream import bridge,binaries,FIXTURE

ROOT=FIXTURE.parent/"anchor-candidates-regtest"
INTENT=FIXTURE.parent/"upstream-v50d"
COMMITMENT="056c2b41da48b0ed6092cd2e0cdeb2152b1e119811ede6f9a52989693dc4a8e7"
ORIGINAL="8e60e7e792169094907b81cd42c7b46f481f74251d93369ac1975357ce1e5a07"
REPLACEMENT="95e11e71aec33e8f8c185f382fc26a4e680415d81b9cf3a1542abd1ff77f7ee6"
SECOND="486d6dde5aaa79a4f59b3545e1d0323597e5ad57098eb19c291452a280b51477"
STEPS=("01-original-pending","02-replacement-included","03-both-qualified","04-selective-reorg","05-requalified")
TIP_PINS=("fc2f46d4f71e9d002d68d3deec8dd4b27de243ea3a7ac674dcace97a8c73cf2f",
"b7cc804576fa094b4dd3f35ce21ddd2de3067bd741b7cc245a0e17410e824e2b",
"cf927d13e40ecf410b92338684765929be11575fa81585e11de78e5478d1a9a2",
"b8fd29f77ac248f12987af7e3a77d291251c052237c35f7b8c5a0a5054d1eec9",
"40e12e3cf71f57c1e89244492bee542e440f7bdfc48a920798bcd4322642abde")
WINDOW_PINS=("67818ce20be72b0524d48e0ecd8d99acbd223fe6959488c006a853d9f0665f0e",
"72ea0e6983fba8ef4dd079f8d3eb62880b0392e7c20c066cb6aef4eb2a650d15",
"895e2aef52cc5b4fb9f2a0f65d270f3bab2577cf1a86ca0ba27b3e2ae9cf5f8d",
"9d35ee6e22dde2855ea99c7ec0014c0bef738160032b513f3e6ee5242b1d4159",
"633ac8cdc459ce08fc121ef628996765e8461d48c7cb654a3f96568a96d6bc53")
CANDIDATE_PINS=("d1d9646cf0c64c6dfe373896d11fccd10c94d5bba71914c070cce292b8be5fb2",
"8d136237cb88eb4a9bb78060d7720420a13347004495c021f09018925994c9e5",
"fe209e8d3cb9fccb10cb7d734f0d8e47ae96132ce3722bcc498fdf8ca3de5390",
"f0fff9e717a8e1eb3425afcfb5004282673371a81658743d37d59956df7cfd98",
"d9f39f8ef883045c1528ab926e823ac5c88b8314b9f0544e96b575f4f1dbf227")


def record_hash(raw):
    return hashlib.sha256(b"ailee-mainnet-anchor-observation-1/record\0"+raw).hexdigest()


def step(i):
    tip=(ROOT/(STEPS[i]+"-tip.json")).read_bytes()
    window=(ROOT/(STEPS[i]+"-window.json")).read_bytes()
    candidates=(ROOT/(STEPS[i]+"-candidates.json")).read_bytes()
    assert (cv.sha(tip),cv.sha(window),cv.sha(candidates))==(TIP_PINS[i],WINDOW_PINS[i],CANDIDATE_PINS[i])
    return s.RegtestContext(tip,TIP_PINS[i],window),json.loads(candidates)


def make_sequence(indices):
    prev="0"*64; records=[]; contexts=[]
    for i in indices:
        ctx,candidates=(None,[]) if i is None else step(i)
        raw=s.make_record("regtest",COMMITMENT,len(records)+1,prev,s.view_selection(ctx),candidates)
        records.append(raw);contexts.append(ctx);prev=record_hash(raw)
    return records,contexts,prev


def evaluate(bridge,binaries,records,contexts,pin,network="regtest",minimum=3):
    p=json.loads((INTENT/"pins.json").read_bytes()); assert p.pop("commitment")==COMMITMENT
    return s.replay(records,contexts,pin,network,minimum,(INTENT/"intent.json").read_bytes(),COMMITMENT,
                     bridge,u.read_admin(INTENT),binaries,**p)


def test_actual_rbf_replacement_same_commitment_counted_once_and_selective_reorg(bridge,binaries):
    evidence=json.loads((ROOT/"rbf-evidence.json").read_bytes())
    assert evidence["original_txid"]==ORIGINAL and evidence["replacement_txid"]==REPLACEMENT
    assert evidence["second_txid"]==SECOND and evidence["commitment"]==COMMITMENT
    records,contexts,pin=make_sequence([0,1,2,None,3,4])
    journal=ROOT.parent/"anchor-journal-v50e"
    assert records==[(journal/f"{i:02}.json").read_bytes() for i in range(1,7)]
    cursor=(journal/"terminal-pin.json").read_bytes()
    assert cv.sha(cursor)=="5882f3796410cec13d36a2ec6076708e2dd06d8389c0ae8416f30fcec4600e4a"
    assert pin==json.loads(cursor)["terminal_pin"]=="5d4363ec481260a2b2a5b32847de2e655e2d7c2e7fd4fbb825ce0d1a8318568f"
    result=evaluate(bridge,binaries,records,contexts,pin)
    obs=result["observations"]
    assert [v["qualified_commitment_count"] for v in obs]==[0,0,1,0,1,1]
    assert obs[0]["candidates"][ORIGINAL]["status"]=="candidate_unconfirmed_or_unknown"
    assert obs[1]["candidates"][REPLACEMENT]["confirmations"]==1
    assert set(obs[2]["qualified_txids"])=={REPLACEMENT,SECOND}
    assert obs[2]["qualified_commitment_count"]==1
    assert obs[3]["status"]=="unavailable" and obs[3]["orphaned_anchors"]==[]
    assert obs[4]["qualified_txids"]==[REPLACEMENT]
    assert obs[4]["candidates"][SECOND]["status"]=="orphaned"
    assert obs[4]["orphaned_anchors"]==[{"txid":SECOND,"block_hash":evidence["orphaned_anchor"],"height":103}]
    assert set(obs[5]["qualified_txids"])=={REPLACEMENT,SECOND}
    assert obs[5]["candidates"][SECOND]["anchor_block_hash"]==evidence["replacement_anchor"]
    assert result["commitment"]==COMMITMENT and result["mainnet_anchored"] is False
    assert result["settlement_verified"] is False and result["broadcast_authorized"] is False
    assert result["record_sha256s"]==[record_hash(x) for x in records]


def test_old_proof_against_replacement_tip_and_stale_cursor_refused(bridge,binaries):
    records,contexts,pin=make_sequence([0,1,2,3])
    with pytest.raises(cv.ViewRefused):
        evaluate(bridge,binaries,records[:-1],contexts[:-1],pin)
    ctx,old=step(2)
    new_ctx,_=step(3)
    stale=s.make_record("regtest",COMMITMENT,4,record_hash(records[2]),s.view_selection(new_ctx),old)
    with pytest.raises(cv.ViewRefused):
        evaluate(bridge,binaries,records[:3]+[stale],contexts[:3]+[new_ctx],record_hash(stale))


@pytest.mark.parametrize("case",["duplicate_txid","changed_tx_bytes","wrong_commitment_output","invalid_branch",
                                  "wrong_height","wrong_tx_count","removed_known_candidate","forged_view_pin",
                                  "missing_view_with_proofs","oversized_candidate_list"])
def test_malformed_candidate_or_cursor_refused_even_if_reselected(bridge,binaries,case):
    records,contexts,_=make_sequence([0,1])
    ctx,candidates=step(2)
    included=next(x for x in candidates if x["inclusion"] is not None)
    if case=="duplicate_txid": candidates.append(candidates[0])
    elif case=="changed_tx_bytes": included["txid_serialization_hex"]=included["txid_serialization_hex"][:-2]+"ff"
    elif case=="wrong_commitment_output":
        tx=included["txid_serialization_hex"].replace(COMMITMENT,"ab"*32)
        included.update(txid_serialization_hex=tx,txid=cv.display_hash(bytes.fromhex(tx)))
        candidates.sort(key=lambda c:c["txid"])
    elif case=="invalid_branch": included["inclusion"]["merkle_branch_hex"]=["00"*32]
    elif case=="wrong_height": included["inclusion"]["anchor_height"]+=1
    elif case=="wrong_tx_count": included["inclusion"]["tx_count"]=1
    elif case=="removed_known_candidate": candidates=[x for x in candidates if x["txid"]!=ORIGINAL]
    elif case=="oversized_candidate_list": candidates=candidates*3
    view=s.view_selection(ctx)
    if case=="forged_view_pin": view="ab"*32
    if case=="missing_view_with_proofs": ctx=None;view=None
    with pytest.raises(cv.ViewRefused):
        candidate=s.make_record("regtest",COMMITMENT,3,record_hash(records[-1]),view,candidates)
        evaluate(bridge,binaries,records+[candidate],contexts+[ctx],record_hash(candidate))


def test_regtest_never_accepted_as_mainnet(bridge,binaries):
    records,contexts,pin=make_sequence([0,1])
    with pytest.raises(cv.ViewRefused):
        evaluate(bridge,binaries,records,contexts,pin,network="mainnet")


def test_mainnet_admin_view_with_no_matching_anchor_never_settles(bridge,binaries):
    p=json.loads((INTENT/"pins.json").read_bytes())
    ctx=s.MainnetContext(u.read_admin(INTENT),{key:p[key] for key in ("enrollment_sha256","a_sha256","b_sha256",
        "request_nonce","now","max_age","minimum_tip_height","minimum_generation")})
    record=s.make_record("mainnet",COMMITMENT,1,"0"*64,s.view_selection(ctx),[])
    result=evaluate(bridge,binaries,[record],[ctx],record_hash(record),network="mainnet")
    assert result["network"]=="mainnet" and result["observations"][0]["tip_height"]==981744
    assert result["observations"][0]["qualified_commitment_count"]==0
    assert not result["mainnet_anchored"] and not result["settlement_verified"]
    # The actual regtest transaction proof cannot be relabelled as mainnet.
    _,candidates=step(2)
    wrong=s.make_record("mainnet",COMMITMENT,1,"0"*64,s.view_selection(ctx),candidates)
    with pytest.raises(cv.ViewRefused):
        evaluate(bridge,binaries,[wrong],[ctx],record_hash(wrong),network="mainnet")


def test_qualified_candidates_not_double_counted_under_changed_policy(bridge,binaries):
    records,contexts,pin=make_sequence([0,1,2])
    result=evaluate(bridge,binaries,records,contexts,pin,minimum=4)
    v=result["observations"][-1]
    assert v["qualified_txids"]==[REPLACEMENT] and v["qualified_commitment_count"]==1
    assert v["candidates"][SECOND]["status"]=="included"


def test_invalid_context_never_creates_view_selection():
    ctx,_=step(0)
    for bad in (s.RegtestContext("not bytes",ctx.tip_sha256,ctx.window),
                s.RegtestContext(b"x"*513,ctx.tip_sha256,ctx.window),
                s.MainnetContext(u.read_admin(INTENT),{})):
        with pytest.raises(cv.ViewRefused):
            s.view_selection(bad)


def test_late_view_mismatch_refused_before_native_intent(bridge, binaries, monkeypatch):
    records, contexts, pin = make_sequence([0, 1, 2, None, 3, 4])
    contexts[-1] = contexts[0]
    def unexpected(*args, **kwargs):
        pytest.fail("unmatched receiver context reached native verification")
    monkeypatch.setattr(u, "verify_intent", unexpected)
    with pytest.raises(cv.ViewRefused, match="ERR_ANCHOR_VIEW_PIN"):
        evaluate(bridge, binaries, records, contexts, pin)
