"""Fresh, actual Bitcoin Core regtest qualification of the v50E journal.

No caller-supplied destination, wallet or commitment. Uses only the existing
isolated loopback Core 30.2 lab and the frozen qualification-only v50D intent.
"""
import json
import os
from pathlib import Path

from pilots.bridge.native import Binaries
from pilots.bridge.tests import regtest
from pilots.mainnet import anchor_set as s, chain_view as cv, upstream as u

FIXTURES=Path(__file__).parent/"fixtures"
COMMITMENT="056c2b41da48b0ed6092cd2e0cdeb2152b1e119811ede6f9a52989693dc4a8e7"


def main():
    root=FIXTURES/"upstream-v50d"
    pins_raw=(root/"pins.json").read_bytes()
    assert cv.sha(pins_raw)=="983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99"
    pins=json.loads(pins_raw)
    assert pins.pop("commitment")==COMMITMENT
    binaries=Binaries(*(os.environ[n] for n in ("BRIDGE_CLOCK","BRIDGE_CLOCK_SHA256","BRIDGE_VERIFY","BRIDGE_VERIFY_SHA256")))
    bridge=u.read_bridge(FIXTURES/"bridge-pair-v49")
    admin=u.read_admin(root)
    raw_intent=(root/"intent.json").read_bytes()
    records=[];contexts=[];previous="0"*64

    def append(ctx,candidates):
        nonlocal previous
        raw=s.make_record("regtest",COMMITMENT,len(records)+1,previous,s.view_selection(ctx),
                          sorted(candidates,key=lambda c:c["txid"]))
        records.append(raw);contexts.append(ctx)
        previous=s.hash_domain(s.RECORD_DOMAIN,raw)

    def observe(core,entries):
        tip_raw=regtest.select_tip(core);tip=json.loads(tip_raw)
        start=tip["height"]-11
        headers=[core.call("getblockheader",core.call("getblockhash",str(n)),"false")
                 for n in range(start,tip["height"]+1)]
        window={"version":"ailee-mainnet-anchor-regtest-window/1","network":"regtest","genesis":tip["genesis"],
                "start_height":start,"headers_hex":headers}
        candidates=[]
        for txid,raw,block in entries:
            inclusion=None
            if block is not None:
                p=json.loads(regtest.export(core,COMMITMENT,txid,block))
                assert p["anchor_tx_hex"]==raw
                inclusion={"anchor_height":p["anchor_height"],"anchor_block_hash":block,"tx_index":p["tx_index"],
                           "tx_count":2,"merkle_branch_hex":p["merkle_branch_hex"]}
            candidates.append({"txid":txid,"txid_serialization_hex":raw,"inclusion":inclusion})
        append(s.RegtestContext(tip_raw,cv.sha(tip_raw),cv.canonical(window)),candidates)

    with regtest.isolated() as core:
        raw=core.wallet("createrawtransaction","[]",json.dumps({"data":COMMITMENT}),"0","true")
        funded=json.loads(core.wallet("fundrawtransaction",raw,'{"change_type":"legacy","replaceable":true,"fee_rate":2}'))
        signed=json.loads(core.wallet("signrawtransactionwithwallet",funded["hex"]))
        assert signed["complete"]
        original=core.call("sendrawtransaction",signed["hex"])
        pending=(original,signed["hex"],None)
        observe(core,[pending])
        bump=json.loads(core.wallet("bumpfee",original,'{"fee_rate":10}'))
        replacement=bump["txid"]
        assert replacement!=original and bump["fee"]>bump["origfee"]
        assert original not in json.loads(core.call("getrawmempool"))
        new_raw=core.call("getrawtransaction",replacement,"false")
        block_a,=core.mine(1)
        first=(replacement,new_raw,block_a)
        observe(core,[pending,first])
        second,block_b=core.anchor(COMMITMENT)
        raw_b=core.call("getrawtransaction",second,"false",block_b)
        assert len({original,replacement,second})==3
        core.mine(2)
        observe(core,[pending,first,(second,raw_b,block_b)])
        append(None,[])
        core.call("invalidateblock",block_b)
        assert core.call("getbestblockhash")==block_a
        core.call("generateblock",core.address,"[]")
        core.call("generateblock",core.address,"[]")
        observe(core,[pending,first,(second,raw_b,None)])
        if second not in json.loads(core.call("getrawmempool")):
            assert core.call("sendrawtransaction",raw_b)==second
        block_b2,=core.mine(1)
        assert block_b2!=block_b
        core.mine(2)
        observe(core,[pending,first,(second,raw_b,block_b2)])
    # Core and wallet gone before the independent replay.
    result=s.replay(records,contexts,previous,"regtest",3,raw_intent,COMMITMENT,bridge,admin,binaries,**pins)
    obs=result["observations"]
    assert [v["qualified_commitment_count"] for v in obs]==[0,0,1,0,1,1]
    assert set(obs[2]["qualified_txids"])=={replacement,second}
    assert obs[3]["status"]=="unavailable" and not obs[3]["orphaned_anchors"]
    assert obs[4]["qualified_txids"]==[replacement] and obs[4]["candidates"][second]["status"]=="orphaned"
    assert set(obs[-1]["qualified_txids"])=={replacement,second}
    assert obs[-1]["candidates"][second]["anchor_block_hash"]==block_b2
    assert result["mainnet_anchored"] is False and result["settlement_verified"] is False
    print("V50E_RBF_REORG_GATE_PASS",json.dumps({"commitment":COMMITMENT,
          "original_txid":original,"replacement_txid":replacement,"second_txid":second,
          "qualified_commitment_counts":[v["qualified_commitment_count"] for v in obs],
          "terminal_pin":previous,"network":"regtest","mainnet_anchored":False},sort_keys=True))


if __name__=="__main__":
    main()
