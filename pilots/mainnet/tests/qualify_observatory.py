"""V50H end-to-end native selection → capsule → disposable Core proofs → status.

The samples use simulated logical heartbeat ticks and controlled sample times
to exercise the stalled/lagging distinction. The actual Bitcoin Core wallet
and all transaction mutations are strictly isolated regtest only.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from pilots.bridge.native import Binaries
from pilots.bridge.tests import regtest
from pilots.mainnet import chain_view as cv,anchor_set as anchors,observatory as o,upstream as u

FIXTURES=Path(__file__).parent/"fixtures"
SCOPE="49"*32


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--report-dir",type=Path)
    args=parser.parse_args()
    native=os.environ["V50_CONTINUITY_CLOCK"]
    binaries=Binaries(*(os.environ[name] for name in ("BRIDGE_CLOCK","BRIDGE_CLOCK_SHA256","BRIDGE_VERIFY","BRIDGE_VERIFY_SHA256")))
    assert cv.sha(Path(native).read_bytes())==binaries.clock_sha256 and Path(native).resolve()==Path(binaries.clock).resolve()
    intent_dir=FIXTURES/"upstream-v50d"
    pin_raw=(intent_dir/"pins.json").read_bytes()
    assert cv.sha(pin_raw)=="983f76b074759803245cfb3daed744285ca6b20e46076323b4346b4d243fec99"
    pins=json.loads(pin_raw); commitment=pins.pop("commitment")
    with tempfile.TemporaryDirectory(prefix="v50h-native-") as tmp:
        state=Path(tmp).resolve()/"state";last_pin=None
        def native_sample(ticks,time_value,outage):
            nonlocal last_pin
            cmd=[native,"--mode","SIMULATED","--continuity-scope",SCOPE,"--fast-ticks",str(ticks),
                 "--state-dir",str(state),"--select-continuity-tip"]
            if last_pin:cmd+=["--continuity-state-pin",last_pin]
            if outage:cmd+=["--simulate-external-outage"]
            out=subprocess.run(cmd,env={"PATH":""},capture_output=True,timeout=20,check=True)
            assert not out.stderr
            doc=json.loads(out.stdout);meta=(state/"runtime_meta.json").read_bytes()
            last_pin=doc["continuity_snapshot_pin"];assert cv.sha(meta)==last_pin
            return o.NativeSample(out.stdout,cv.sha(out.stdout),time_value,meta)
        offline=native_sample(600,100,True)
        selected=native_sample(100,110,False)
        later=native_sample(100,120,True)
        stalled=native_sample(0,180,True)
        context=o.CapsuleContext(selected,SCOPE,(intent_dir/"intent.json").read_bytes(),commitment,
                    u.read_bridge(FIXTURES/"bridge-pair-v49"),u.read_admin(intent_dir),binaries,pins)
        capsule=o.build_capsule(context)
        raw_capsule=cv.canonical(capsule["capsule"]);digest=capsule["commitment"]
        assert digest!=commitment and capsule["capsule"]["independently_replayed_epoch_count"]==1
        print("V50H_RUNTIME_CAPSULE",digest,flush=True)
        records=[];contexts=[];previous="0"*64
        def capture(core,txid,tx_raw,block_hash):
            nonlocal previous
            tip_raw=regtest.select_tip(core);tip=json.loads(tip_raw);start=tip["height"]-11
            headers=[core.call("getblockheader",core.call("getblockhash",str(n)),"false")
                     for n in range(start,tip["height"]+1)]
            window=cv.canonical({"version":"ailee-mainnet-anchor-regtest-window/1","network":"regtest",
                        "genesis":tip["genesis"],"start_height":start,"headers_hex":headers})
            ctx=anchors.RegtestContext(tip_raw,cv.sha(tip_raw),window)
            proof=None
            if block_hash:
                attachment=json.loads(regtest.export(core,digest,txid,block_hash))
                assert attachment["anchor_tx_hex"]==tx_raw
                proof={"anchor_height":attachment["anchor_height"],"anchor_block_hash":block_hash,
                       "tx_index":attachment["tx_index"],"tx_count":2,"merkle_branch_hex":attachment["merkle_branch_hex"]}
            candidate={"txid":txid,"txid_serialization_hex":tx_raw,"inclusion":proof}
            rec=anchors.make_record("regtest",digest,len(records)+1,previous,anchors.view_selection(ctx),[candidate])
            records.append(rec);contexts.append(ctx);previous=anchors.hash_domain(anchors.RECORD_DOMAIN,rec)
            return o.AnchorContext(raw_capsule,digest,context,list(records),list(contexts),previous,"regtest",3)
        def project(prev,curr,anchor=None):
            return o.project(prev,curr,scope=SCOPE,now=curr.sampled_at,stall_seconds=30,max_age=20,
                             max_ticks_without_checkpoint=100,selection_origin=selected,anchor=anchor)
        reports={"healthy-l1-lagging":project(selected,later),"continuity-stalled":project(later,stalled)}
        assert reports["healthy-l1-lagging"]["heartbeat_status"]=="progressing"
        assert reports["continuity-stalled"]["heartbeat_status"]=="stalled"
        with regtest.isolated() as core:
            txid,block=core.anchor(digest)
            tx_raw=core.call("getrawtransaction",txid,"false",block)
            core.mine(2)
            confirmed=capture(core,txid,tx_raw,block)
            core.call("invalidateblock",block)
            for _ in range(3):core.call("generateblock",core.address,"[]")
            orphaned=capture(core,txid,tx_raw,None)
            if txid not in json.loads(core.call("getrawmempool")):
                assert core.call("sendrawtransaction",tx_raw)==txid
            new_block,=core.mine(1);assert new_block!=block
            core.mine(2)
            requalified=capture(core,txid,tx_raw,new_block)
        # Independent replay after Core and its disposable wallet are gone.
        reports["regtest-qualified"]=project(selected,later,confirmed)
        reports["regtest-reorg"]=project(selected,later,orphaned)
        reports["regtest-requalified"]=project(selected,later,requalified)
        assert reports["regtest-qualified"]["current_verified_anchor"]["height"]==102
        assert reports["regtest-reorg"]["current_verified_anchor"] is None
        assert reports["regtest-reorg"]["last_historical_verified_anchor"]["height"]==102
        assert reports["regtest-reorg"]["reorg_reconciliation_state"]=="reorg_reconciling"
        assert reports["regtest-requalified"]["reorg_reconciliation_state"]=="requalified"
        assert reports["regtest-requalified"]["current_verified_anchor"]["block_hash"]==new_block
        assert all(r["last_verified_mainnet_anchor_height"] is None and not r["settlement_verified"] for r in reports.values())
        if args.report_dir:
            args.report_dir.mkdir(mode=0o700,parents=False,exist_ok=False)
            output={}
            for name,report in reports.items():
                raw=cv.canonical(report)
                (args.report_dir/(name+".json")).write_bytes(raw)
                output[name]=cv.sha(raw)
            (args.report_dir/"pins.json").write_bytes(cv.canonical(output))
        print("V50H_NATIVE_END_TO_END_GATE_PASS",json.dumps({"capsule_commitment":digest,
            "heartbeat_ticks":[600,700,800,800],"selected_count":capsule["capsule"]["selected_checkpoint_count"],
            "matched_signed_epoch":1,"other_local_only_checkpoints":capsule["capsule"]["local_only_checkpoint_count"],
            "regtest_anchor_height":102,"reorg_state":"reorg_reconciling","requalified":True,
            "mainnet_settlement_verified":False},sort_keys=True),flush=True)


if __name__=="__main__":
    main()
